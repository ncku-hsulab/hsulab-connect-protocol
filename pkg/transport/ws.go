package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// wsHandshakeTimeout bounds the TLS and HTTP upgrade of the WebSocket transport.
const wsHandshakeTimeout = 10 * time.Second

// dialWS opens wss://…/v1/ws over HTTP/1.1, then runs yamux on the WebSocket's byte stream. The
// proxy environment is honored, because the WebSocket is the transport that works through one.
func dialWS(ctx context.Context, wsURL string, tlsConf *tls.Config) (carrier, error) {
	if wsURL == "" {
		return nil, ErrNoAddress
	}
	if tlsConf == nil {
		return nil, errors.New("transport: WebSocket dial needs a TLS configuration")
	}
	// The WebSocket path is HTTP/1.1. Override ALPN here, so no caller can offer hsulab-connect/1.
	wsConf := tlsConf.Clone()
	wsConf.NextProtos = []string{WebSocketALPN}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     wsConf,
		TLSHandshakeTimeout: wsHandshakeTimeout,
	}
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	// net/http clears NextProtos for WebSocket upgrades, so the configured http/1.1 would never
	// reach the wire. A direct connection therefore does its own TLS handshake. A proxied one
	// cannot, because net/http would run the handshake against the proxy address; it keeps the
	// standard path, and the relay accepts a WebSocket with no ALPN as well.
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err == nil && proxy == nil {
		transport.DialTLSContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialTLSHTTP1(ctx, addr, wsConf)
		}
	}
	client := &http.Client{Transport: transport}
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:      client,
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	nc := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	sess, err := yamux.Client(nc, YamuxConfig())
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return yamuxCarrier{sess}, nil
}

// dialTLSHTTP1 dials addr and completes a TLS handshake with conf, offering the ALPN list in conf.
func dialTLSHTTP1(ctx context.Context, addr string, conf *tls.Config) (net.Conn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := conf.Clone()
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		c.ServerName = host
	}
	hctx, cancel := context.WithTimeout(ctx, wsHandshakeTimeout)
	defer cancel()
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
