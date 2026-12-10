package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// wsHandshakeTimeout bounds the TLS and HTTP upgrade of the WebSocket transport.
const wsHandshakeTimeout = 10 * time.Second

// proxyFromEnvironment is net/http's proxy lookup (HTTPS_PROXY, HTTP_PROXY, NO_PROXY); tests replace it.
var proxyFromEnvironment = http.ProxyFromEnvironment

// proxyFor returns the proxy for a WebSocket URL, or nil for a direct connection. The upgrade is an https request
// (wss) or an http one (ws), so the proxy settings apply as they do for that URL; looking the wss URL itself up
// never finds a proxy.
func proxyFor(u *url.URL) (*url.URL, error) {
	h := *u
	switch h.Scheme {
	case "wss":
		h.Scheme = "https"
	case "ws":
		h.Scheme = "http"
	}
	return proxyFromEnvironment(&http.Request{URL: &h})
}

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
	ws, err := openWebSocket(ctx, wsURL, wsConf)
	if err != nil {
		return nil, err
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	sess, err := yamux.Client(nc, YamuxConfig())
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return yamuxCarrier{sess}, nil
}

// openWebSocket shares the proxy, outer TLS and upgrade path between both WebSocket carriers.
func openWebSocket(ctx context.Context, wsURL string, conf *tls.Config) (*websocket.Conn, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	proxy, err := proxyFor(u)
	if err != nil {
		return nil, fmt.Errorf("transport: proxy setting: %w", err)
	}
	proxyHost := ""
	if proxy != nil {
		proxyHost = proxy.Host
	}
	wsObserve(ctx, "proxy", 0, proxyHost, 0, nil)

	// Use our own TLS dialer so the relay's ALPN reaches the wire and an HTTPS proxy never sees its client cert.
	dialCtx := ctx
	ht := &http.Transport{
		TLSClientConfig: conf,
		DialTLSContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			// net/http can detach its dial context from the request. This fresh transport belongs to one dial.
			return dialTLSHTTP1(dialCtx, addr, conf, proxy)
		},
	}
	var upgradeStart chan time.Time
	if ctx.Value(wsTraceKey{}) != nil {
		upgradeStart = make(chan time.Time, 1)
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			select {
			case upgradeStart <- time.Now():
			default:
			}
		}})
	}
	ws, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:      &http.Client{Transport: ht},
		CompressionMode: websocket.CompressionDisabled,
	})
	select {
	case start := <-upgradeStart:
		wsObserve(ctx, "ws_upgrade", time.Since(start), "", wsHTTPStatus(resp), err)
	default:
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		ht.CloseIdleConnections()
	}
	return ws, err
}

// dialTLSHTTP1 reaches addr, directly or through proxy, and completes a TLS handshake with conf, offering the ALPN
// list in conf.
func dialTLSHTTP1(ctx context.Context, addr string, conf *tls.Config, proxy *url.URL) (net.Conn, error) {
	var raw net.Conn
	var err error
	if proxy != nil {
		raw, err = dialViaProxy(ctx, proxy, addr, conf.RootCAs)
	} else {
		finish := wsStage(ctx, "socket")
		var d net.Dialer
		raw, err = d.DialContext(wsDNSTrace(ctx), "tcp", addr)
		finish("", 0, err)
	}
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
	finish := wsStage(ctx, "tls")
	err = conn.HandshakeContext(hctx)
	finish(wsIssuer(conn.ConnectionState()), 0, err)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// dialViaProxy opens a CONNECT tunnel to addr through an http:// or https:// proxy. An https:// proxy is reached over
// TLS verified for the proxy's own name against roots (nil: the system roots); it never sees the client certificate.
// Errors start with "proxyconnect" and name the proxy without its credentials.
func dialViaProxy(ctx context.Context, proxy *url.URL, addr string, roots *x509.CertPool) (_ net.Conn, err error) {
	finish := wsStage(ctx, "proxy_connect")
	defer func() { finish("", 0, err) }()
	port := proxy.Port()
	switch proxy.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return nil, fmt.Errorf("proxyconnect: unsupported proxy scheme %q", proxy.Scheme)
	}
	proxyAddr := net.JoinHostPort(proxy.Hostname(), port)
	var d net.Dialer
	conn, err := d.DialContext(wsDNSTrace(ctx), "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("proxyconnect %s: %w", proxyAddr, err)
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, fmt.Errorf("proxyconnect %s: %w", proxyAddr, err)
	}
	hctx, cancel := context.WithTimeout(ctx, wsHandshakeTimeout)
	defer cancel()
	if proxy.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: proxy.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(hctx); err != nil {
			return fail(err)
		}
		conn = tc
	}
	deadline, _ := hctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(hctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{},
	}
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+auth)
	}
	if err := req.Write(conn); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fail(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("proxy answered HTTP %d", resp.StatusCode))
	}
	if br.Buffered() > 0 {
		return fail(errors.New("proxy sent data before the tunnel opened"))
	}
	stop()
	if err := hctx.Err(); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
