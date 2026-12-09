package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// tunnelHost is the public name of the tunnel endpoint in these tests. The inspecting proxy sends every tunnel to
// the test server, so the name never has to resolve.
const tunnelHost = "tunnel.example"

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issue(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tunnelRelay serves the tunnel endpoint like the relay: plain WebSocket upgrade, then the inner TLS 1.3 with inner
// as the server certificate and a client certificate required, then yamux with an echo stream.
type tunnelRelay struct {
	srv        *httptest.Server
	clientCert atomic.Bool
}

func newTunnelRelay(t *testing.T, inner tls.Certificate) *tunnelRelay {
	t.Helper()
	r := &tunnelRelay{}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != TunnelPath {
			http.NotFound(w, req)
			return
		}
		ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		tc := tls.Server(nc, &tls.Config{
			Certificates: []tls.Certificate{inner}, ClientAuth: tls.RequireAnyClientCert,
			MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		})
		ctx, cancel := context.WithTimeout(req.Context(), TunnelHandshakeTimeout)
		defer cancel()
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return
		}
		r.clientCert.Store(len(tc.ConnectionState().PeerCertificates) > 0)
		sess, err := yamux.Server(tc, YamuxConfig())
		if err != nil {
			return
		}
		defer func() { _ = sess.Close() }()
		for {
			st, err := sess.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(st, st); _ = st.Close() }()
		}
	}))
	r.srv.TLS = &tls.Config{NextProtos: []string{WebSocketALPN}}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// inspectingProxy is a TLS-inspecting CONNECT proxy, as on an egress gateway: it ends the client's TLS with a
// certificate it makes for the requested name, signed by its own CA, opens its own TLS to the upstream and copies the
// plaintext, which it records. idle, when set, closes a tunnel that has been silent that long.
type inspectingProxy struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen bytes.Buffer
}

func newInspectingProxy(t *testing.T, ca *testCA, upstream *httptest.Server, idle time.Duration) *inspectingProxy {
	t.Helper()
	p := &inspectingProxy{}
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upstream.Certificate())
	upAddr := upstream.Listener.Addr().String()
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		host, _, _ := net.SplitHostPort(r.Host)
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = buf.Flush()
		forged := ca.issue(t, host)
		down := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{forged}, NextProtos: []string{"http/1.1"}})
		if err := down.HandshakeContext(r.Context()); err != nil {
			return
		}
		td := &tls.Dialer{Config: &tls.Config{RootCAs: upRoots, ServerName: "example.com", NextProtos: []string{"http/1.1"}}}
		up, err := td.DialContext(r.Context(), "tcp", upAddr)
		if err != nil {
			return
		}
		defer func() { _ = up.Close() }()
		var last atomic.Int64
		last.Store(time.Now().UnixNano())
		done := make(chan struct{})
		copyOut := func(dst io.Writer, src io.Reader, record bool) {
			b := make([]byte, 32<<10)
			for {
				n, err := src.Read(b)
				if n > 0 {
					last.Store(time.Now().UnixNano())
					if record {
						p.mu.Lock()
						p.seen.Write(b[:n])
						p.mu.Unlock()
					}
					if _, err := dst.Write(b[:n]); err != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go func() { copyOut(up, down, true); _ = up.Close(); _ = down.Close() }()
		go func() { copyOut(down, up, false); _ = up.Close(); _ = down.Close(); close(done) }()
		if idle <= 0 {
			<-done
			return
		}
		tick := time.NewTicker(idle / 4)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if time.Since(time.Unix(0, last.Load())) > idle {
					_ = up.Close()
					_ = down.Close()
				}
			}
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *inspectingProxy) plaintext() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.seen.Bytes())
}

// tunnelClientTLS is the client's base configuration: its own certificate, the relay's name, and system roots that
// include the inspecting proxy's CA.
func tunnelClientTLS(t *testing.T, system *x509.CertPool) *tls.Config {
	t.Helper()
	self := newTestCA(t, "client").issue(t, "client")
	return &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "relay.hsulab.net", RootCAs: system,
		Certificates: []tls.Certificate{self}, NextProtos: []string{ALPN},
	}
}

func tunnelURL(host string) string { return "wss://" + host + TunnelPath }

func TestTunnelThroughInspectingProxy(t *testing.T) {
	pinned := newTestCA(t, "tunnel CA")
	relay := newTunnelRelay(t, pinned.issue(t, "relay.hsulab.net"))
	proxyCA := newTestCA(t, "egress proxy CA")
	proxy := newInspectingProxy(t, proxyCA, relay.srv, 0)
	pu, _ := url.Parse(proxy.srv.URL)
	asked := useProxy(t, pu)

	car, err := dialTunnel(context.Background(), tunnelURL(tunnelHost+":443"), tunnelClientTLS(t, proxyCA.pool), pinned.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = car.close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := car.openStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("only-the-relay-may-read-this")
	if _, err := st.Write(secret); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(secret))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("echo = %q, %v", got, err)
	}
	_ = st.Close()

	if !slices.Equal(*asked, []string{"https"}) {
		t.Errorf("proxy looked up for %v, want the https URL", *asked)
	}
	if !relay.clientCert.Load() {
		t.Error("the relay saw no client certificate inside the tunnel")
	}
	seen := proxy.plaintext()
	if !bytes.Contains(seen, []byte("GET "+TunnelPath)) {
		t.Fatalf("the proxy did not inspect the upgrade; saw %q", seen)
	}
	if bytes.Contains(seen, secret) {
		t.Error("the proxy read stream content")
	}
}

// A proxy (or anyone else) whose CA is in the system roots cannot stand in for the relay inside the tunnel: the inner
// certificate must chain to the pinned tunnel CA.
func TestTunnelRefusesInnerCertificateFromSystemRoots(t *testing.T) {
	pinned := newTestCA(t, "tunnel CA")
	proxyCA := newTestCA(t, "egress proxy CA")
	mitm := newTunnelRelay(t, proxyCA.issue(t, "relay.hsulab.net"))
	proxy := newInspectingProxy(t, proxyCA, mitm.srv, 0)
	pu, _ := url.Parse(proxy.srv.URL)
	useProxy(t, pu)

	car, err := dialTunnel(context.Background(), tunnelURL(tunnelHost), tunnelClientTLS(t, proxyCA.pool), pinned.pool)
	if err == nil {
		_ = car.close()
		t.Fatal("inner TLS accepted a certificate from the system roots")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("err = %v, want an unknown authority", err)
	}
	if mitm.clientCert.Load() {
		t.Error("the client certificate was sent to an unverified relay")
	}
}

func TestTunnelDirect(t *testing.T) {
	pinned := newTestCA(t, "tunnel CA")
	relay := newTunnelRelay(t, pinned.issue(t, "relay.hsulab.net"))
	useProxy(t, nil)
	conf := tunnelClientTLS(t, x509.NewCertPool())
	conf.RootCAs.AddCert(relay.srv.Certificate())
	car, err := dialTunnel(context.Background(), "wss://"+relay.srv.Listener.Addr().String()+TunnelPath, conf, pinned.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = car.close() }()
	echo(t, car)
}

func TestTunnelNeedsPinnedRoots(t *testing.T) {
	if _, err := dialTunnel(context.Background(), tunnelURL(tunnelHost), &tls.Config{}, nil); !errors.Is(err, errTunnelRoots) {
		t.Fatalf("err = %v, want errTunnelRoots", err)
	}
	if _, err := dialTunnel(context.Background(), "", &tls.Config{}, TunnelCA()); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("err = %v, want ErrNoAddress", err)
	}
	if (&Client{}).tunnelRoots() == nil {
		t.Fatal("no default tunnel roots")
	}
}

// The embedded CA can sign only the relay's tunnel name.
func TestEmbeddedTunnelCA(t *testing.T) {
	var certs []*x509.Certificate
	rest := tunnelCAPEM
	for {
		var der []byte
		der, rest = pemCert(rest)
		if der == nil {
			break
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		t.Fatal("no tunnel CA embedded")
	}
	for _, c := range certs {
		if !c.IsCA || !c.MaxPathLenZero {
			t.Errorf("%s: not a path-length-zero CA", c.Subject)
		}
		if !slices.Equal(c.PermittedDNSDomains, []string{"relay.hsulab.net"}) || !c.PermittedDNSDomainsCritical {
			t.Errorf("%s: permitted names %v, want only relay.hsulab.net", c.Subject, c.PermittedDNSDomains)
		}
	}
}

// A quiet tunnel survives a proxy that closes idle connections, because the client pings; without the pings the same
// proxy ends it.
func TestTunnelPingOutlivesProxyIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		every time.Duration
		alive bool
	}{{"pings", 50 * time.Millisecond, true}, {"no pings", time.Hour, false}} {
		t.Run(tc.name, func(t *testing.T) {
			prev := tunnelPingEvery
			tunnelPingEvery = tc.every
			t.Cleanup(func() { tunnelPingEvery = prev })
			pinned := newTestCA(t, "tunnel CA")
			relay := newTunnelRelay(t, pinned.issue(t, "relay.hsulab.net"))
			proxyCA := newTestCA(t, "egress proxy CA")
			proxy := newInspectingProxy(t, proxyCA, relay.srv, 300*time.Millisecond)
			pu, _ := url.Parse(proxy.srv.URL)
			useProxy(t, pu)
			car, err := dialTunnel(context.Background(), tunnelURL(tunnelHost), tunnelClientTLS(t, proxyCA.pool), pinned.pool)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = car.close() }()
			time.Sleep(time.Second)
			select {
			case <-car.done():
				if tc.alive {
					t.Fatal("the tunnel ended while idle")
				}
			default:
				if !tc.alive {
					t.Fatal("the proxy's idle timeout did not apply; the test proves nothing")
				}
				echo(t, car)
			}
		})
	}
}

func TestRaceIncludesTunnelOnlyWithAURL(t *testing.T) {
	c := &Client{NetworkKey: func(Target) string { return "" }}
	order, _, err := c.plan(context.Background(), Target{Host: "relay.test", WSURL: "wss://relay.test/v1/ws"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(order, KindWSTunnel) {
		t.Fatalf("order %v has the tunnel without a URL", order)
	}
	order, _, _ = c.plan(context.Background(), Target{Host: "relay.test", TunnelURL: "wss://t.test/v1/tunnel"}, "")
	if !slices.Equal(order, []Kind{KindQUIC, KindTCP, KindWS, KindWSTunnel}) {
		t.Fatalf("order = %v", order)
	}
	if !strings.Contains(string(KindWSTunnel), "ws") || !validKind(KindWSTunnel) {
		t.Fatal("ws-tunnel is not a valid kind")
	}
}

// pemCert returns the DER of the next CERTIFICATE block and the rest, or nil.
func pemCert(b []byte) ([]byte, []byte) {
	for {
		blk, rest := pem.Decode(b)
		if blk == nil {
			return nil, nil
		}
		if blk.Type == "CERTIFICATE" {
			return blk.Bytes, rest
		}
		b = rest
	}
}
