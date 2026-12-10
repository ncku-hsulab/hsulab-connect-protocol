package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// wsRelay is a WebSocket relay that echoes one stream and records the ALPN of each connection.
func wsRelay(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var alpn []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		alpn = append(alpn, r.TLS.NegotiatedProtocol)
		mu.Unlock()
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		sess, err := yamux.Server(websocket.NetConn(context.Background(), c, websocket.MessageBinary), YamuxConfig())
		if err != nil {
			return
		}
		st, err := sess.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(st, st)
	}))
	srv.TLS = &tls.Config{NextProtos: []string{WebSocketALPN}, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &alpn
}

// connectProxy is an HTTP CONNECT proxy: plain (http://) or over TLS (https://). It records the tunnels it opened
// and whether a client certificate reached it.
type connectProxy struct {
	srv     *httptest.Server
	mu      sync.Mutex
	tunnels []string
	auth    []string
	gotCert bool
	deny    int
	delay   time.Duration
}

func newConnectProxy(t *testing.T, overTLS bool) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		p.mu.Lock()
		p.tunnels = append(p.tunnels, r.Host)
		p.auth = append(p.auth, r.Header.Get("Proxy-Authorization"))
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			p.gotCert = true
		}
		deny, delay := p.deny, p.delay
		p.mu.Unlock()
		if deny != 0 {
			http.Error(w, "no", deny)
			return
		}
		if !sleepCtx(r.Context(), delay) {
			return
		}
		upstream, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = buf.Flush()
		go func() { _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
	}))
	if overTLS {
		p.srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}, ClientAuth: tls.RequestClientCert}
		p.srv.StartTLS()
	} else {
		p.srv.Start()
	}
	t.Cleanup(p.srv.Close)
	return p
}

// useProxy makes the environment lookup answer proxy and records the URL schemes it was asked for.
func useProxy(t *testing.T, proxy *url.URL) *[]string {
	t.Helper()
	var asked []string
	prev := proxyFromEnvironment
	proxyFromEnvironment = func(r *http.Request) (*url.URL, error) {
		asked = append(asked, r.URL.Scheme)
		return proxy, nil
	}
	t.Cleanup(func() { proxyFromEnvironment = prev })
	return &asked
}

func wsClientTLS(t *testing.T, relay *httptest.Server, extra ...*httptest.Server) *tls.Config {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(relay.Certificate())
	for _, s := range extra {
		if c := s.Certificate(); c != nil {
			roots.AddCert(c)
		}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "example.com", RootCAs: roots,
		Certificates: []tls.Certificate{relay.TLS.Certificates[0]},
		NextProtos:   []string{ALPN},
	}
}

// echo checks that the carrier carries a stream end to end.
func echo(t *testing.T, car carrier) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := car.openStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	_ = st.Close()
}

func TestWebSocketThroughProxy(t *testing.T) {
	for _, overTLS := range []bool{false, true} {
		name := map[bool]string{false: "http proxy", true: "https proxy"}[overTLS]
		t.Run(name, func(t *testing.T) {
			relay, alpn := wsRelay(t)
			proxy := newConnectProxy(t, overTLS)
			pu, _ := url.Parse(proxy.srv.URL)
			pu.User = url.UserPassword("ops", "s3cret")
			asked := useProxy(t, pu)
			wsURL := "wss://" + relay.Listener.Addr().String() + WebSocketPath

			car, err := dialWS(context.Background(), wsURL, wsClientTLS(t, relay, proxy.srv))
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = car.close() }()
			echo(t, car)

			if len(*asked) != 1 || (*asked)[0] != "https" {
				t.Fatalf("proxy looked up for %v, want the https form of the wss URL", *asked)
			}
			proxy.mu.Lock()
			defer proxy.mu.Unlock()
			if len(proxy.tunnels) != 1 || proxy.tunnels[0] != relay.Listener.Addr().String() {
				t.Fatalf("tunnels = %v", proxy.tunnels)
			}
			if !strings.HasPrefix(proxy.auth[0], "Basic ") {
				t.Fatalf("Proxy-Authorization = %q", proxy.auth[0])
			}
			if proxy.gotCert {
				t.Fatal("the client certificate reached the proxy")
			}
			if len(*alpn) != 1 || (*alpn)[0] != WebSocketALPN {
				t.Fatalf("relay ALPN = %v, want http/1.1 end to end", *alpn)
			}
		})
	}
}

func TestWebSocketDirectWithoutProxy(t *testing.T) {
	relay, alpn := wsRelay(t)
	useProxy(t, nil)
	car, err := dialWS(context.Background(), "wss://"+relay.Listener.Addr().String()+WebSocketPath, wsClientTLS(t, relay))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = car.close() }()
	echo(t, car)
	if len(*alpn) != 1 || (*alpn)[0] != WebSocketALPN {
		t.Fatalf("relay ALPN = %v", *alpn)
	}
}

// A proxy that refuses the tunnel is reported as proxyconnect, without the proxy's credentials.
func TestWebSocketProxyRefusalKeepsCredentialsOut(t *testing.T) {
	relay, _ := wsRelay(t)
	proxy := newConnectProxy(t, true)
	proxy.deny = http.StatusForbidden
	pu, _ := url.Parse(proxy.srv.URL)
	pu.User = url.UserPassword("ops", "s3cret")
	useProxy(t, pu)
	_, err := dialWS(context.Background(), "wss://"+relay.Listener.Addr().String()+WebSocketPath, wsClientTLS(t, relay, proxy.srv))
	if err == nil || !strings.Contains(err.Error(), "proxyconnect") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "ops") {
		t.Fatalf("credentials in %v", err)
	}
}

// An https:// proxy is verified for its own name: one whose certificate the roots don't trust is refused before
// CONNECT, so no request reaches it.
func TestWebSocketHTTPSProxyIsVerified(t *testing.T) {
	relay, _ := wsRelay(t)
	proxy := newConnectProxy(t, true)
	pu, _ := url.Parse(strings.Replace(proxy.srv.URL, "127.0.0.1", "localhost", 1))
	useProxy(t, pu)
	conf := wsClientTLS(t, relay)
	conf.RootCAs = x509.NewCertPool() // trusts neither
	_, err := dialWS(context.Background(), "wss://"+relay.Listener.Addr().String()+WebSocketPath, conf)
	if err == nil || !strings.Contains(err.Error(), "proxyconnect") {
		t.Fatalf("err = %v", err)
	}
	if len(proxy.tunnels) != 0 {
		t.Fatalf("CONNECT reached an unverified proxy: %v", proxy.tunnels)
	}
}

func TestRaceTunnelThroughSlowHTTPSProxy(t *testing.T) {
	inner := newTestCA(t, "tunnel CA")
	relay := newTunnelRelay(t, inner.issue(t, "example.com"))
	proxy := newConnectProxy(t, true)
	proxy.mu.Lock()
	proxy.delay = 4 * time.Second
	proxy.mu.Unlock()
	u, err := url.Parse(proxy.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	useProxy(t, u)
	c := &Client{TunnelRoots: inner.pool}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	p, err := c.DialPath(ctx, Target{Host: "example.com", TunnelURL: relay.srv.URL + TunnelPath}, DialOptions{
		TLSConfig: wsClientTLS(t, relay.srv, proxy.srv),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if p.Kind() != KindWSTunnel {
		t.Fatalf("winner = %s", p.Kind())
	}
	st, err := p.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestTunnelProbeTraceDistinguishesHandshakeFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stage  string
		status int
	}{
		{"proxy 503", "proxy_connect", 0},
		{"upgrade timeout", "ws_upgrade", 0},
		{"inner TLS failure", "inner_tls", http.StatusSwitchingProtocols},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.stage == "ws_upgrade" {
					<-r.Context().Done()
					return
				}
				ws, err := websocket.Accept(w, r, nil)
				if err == nil {
					_ = ws.CloseNow()
				}
			}))
			t.Cleanup(outer.Close)
			proxy := newConnectProxy(t, true)
			if tc.stage == "proxy_connect" {
				proxy.mu.Lock()
				proxy.deny = http.StatusServiceUnavailable
				proxy.mu.Unlock()
			}
			u, err := url.Parse(proxy.srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			u.User = url.UserPassword("proxy-user", "test-secret")
			useProxy(t, u)
			c := &Client{Budget: 500 * time.Millisecond}
			var mu sync.Mutex
			var failed, issuer, host string
			var status int
			ctx, cancel := c.WebSocketProbeContext(context.Background(), func(stage string, elapsed time.Duration, detail string, code int, err error) {
				mu.Lock()
				defer mu.Unlock()
				if elapsed < 0 {
					return
				}
				switch stage {
				case "proxy":
					host = detail
				case "tls":
					issuer = detail
				case "ws_upgrade":
					status = code
				}
				if err != nil {
					failed = stage
				}
			})
			defer cancel()
			_, err = c.DialPath(ctx, Target{Host: "example.com", TunnelURL: outer.URL + TunnelPath}, DialOptions{
				TLSConfig: wsClientTLS(t, outer, proxy.srv), Force: KindWSTunnel,
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil || strings.Contains(err.Error(), "test-secret") || host != u.Host || failed != tc.stage || status != tc.status {
				t.Fatalf("stage %q, status %d, proxy %q, error %v", failed, status, host, err)
			}
			if tc.stage != "proxy_connect" && issuer != outer.Certificate().Issuer.CommonName {
				t.Errorf("issuer = %q, want %q", issuer, outer.Certificate().Issuer.CommonName)
			}
		})
	}
}
