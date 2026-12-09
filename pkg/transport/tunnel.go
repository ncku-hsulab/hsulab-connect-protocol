package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// The WebSocket tunnel (PROTOCOL.md 8.1a) works through egress proxies that inspect TLS. The outer leg is an ordinary
// wss request to a publicly trusted host; a proxy may end that TLS and re-sign it, so the outer certificate is checked
// against the system roots and carries nothing but the upgrade. Inside the WebSocket the client runs a full TLS 1.3
// handshake with the relay: the client certificate as on the other transports, and the relay's certificate verified
// only against the pinned tunnel CA below, never the system roots. The proxy sees the destination, the timing and the
// volume, never the content.

// tunnelCAPEM is the tunnel CA (tools/tunnelcert). Its key is kept offline; it signs only the relay's tunnel
// certificate for relay.hsulab.net. More than one certificate may be listed during a rotation.
//
//go:embed tunnel_ca.pem
var tunnelCAPEM []byte

// TunnelCA returns the pinned roots of the tunnel's inner TLS.
func TunnelCA() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(tunnelCAPEM) {
		panic("transport: embedded tunnel CA does not parse")
	}
	return pool
}

func (c *Client) tunnelRoots() *x509.CertPool {
	if c.TunnelRoots != nil {
		return c.TunnelRoots
	}
	return TunnelCA()
}

// tunnelPingEvery is TunnelPingInterval; tests shorten it.
var tunnelPingEvery = TunnelPingInterval

// errTunnelRoots is returned when the inner TLS has no pinned roots.
var errTunnelRoots = errors.New("transport: tunnel needs pinned roots")

// dialTunnel opens the WebSocket at tunnelURL (directly or through the proxy from the environment), runs the inner
// TLS with tlsConf's client certificate, server name and ALPN, verified against roots, and then yamux.
func dialTunnel(ctx context.Context, tunnelURL string, tlsConf *tls.Config, roots *x509.CertPool) (carrier, error) {
	if tunnelURL == "" {
		return nil, ErrNoAddress
	}
	if tlsConf == nil {
		return nil, errors.New("transport: tunnel dial needs a TLS configuration")
	}
	if roots == nil {
		return nil, errTunnelRoots
	}
	u, err := url.Parse(tunnelURL)
	if err != nil {
		return nil, err
	}
	proxy, err := proxyFor(u)
	if err != nil {
		return nil, fmt.Errorf("transport: proxy setting: %w", err)
	}
	// Outer leg: no client certificate, the tunnel host's own name, the roots of the base configuration (nil: the
	// system roots, which include a TLS-inspecting proxy's CA where one is installed).
	outer := &tls.Config{
		RootCAs:    tlsConf.RootCAs,
		ServerName: u.Hostname(),
		NextProtos: []string{WebSocketALPN},
		MinVersion: tls.VersionTLS12,
	}
	ht := &http.Transport{
		TLSClientConfig:     outer,
		TLSHandshakeTimeout: wsHandshakeTimeout,
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialTLSHTTP1(ctx, addr, outer, proxy)
		},
	}
	ws, resp, err := websocket.Dial(ctx, tunnelURL, &websocket.DialOptions{
		HTTPClient:      &http.Client{Transport: ht},
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		ht.CloseIdleConnections()
		return nil, err
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)

	// Inner leg: the relay's TLS 1.3 exactly as on TCP, except that only the pinned roots are trusted.
	inner := tlsConf.Clone()
	inner.RootCAs = roots
	inner.MinVersion = tls.VersionTLS13
	inner.NextProtos = []string{ALPN}
	tc := tls.Client(nc, inner)
	hctx, cancel := context.WithTimeout(ctx, TunnelHandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("tunnel: inner tls: %w", err)
	}
	if err := CheckALPN(tc.ConnectionState()); err != nil {
		_ = tc.Close()
		return nil, err
	}
	sess, err := yamux.Client(tc, YamuxConfig())
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	// The pings outlive the dial; the session's end stops them.
	go pingTunnel(context.WithoutCancel(ctx), ws, sess.CloseChan(), tunnelPingEvery)
	return yamuxCarrier{sess}, nil
}

// pingTunnel sends WebSocket pings until done closes, so that a proxy's idle timer never ends a quiet tunnel. A ping
// that is not answered is left to yamux's keepalive, which ends the session.
func pingTunnel(ctx context.Context, ws *websocket.Conn, done <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, every)
			_ = ws.Ping(pctx)
			cancel()
		}
	}
}
