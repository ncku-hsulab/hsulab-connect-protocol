package transport

import (
	"crypto/tls"
	"errors"
	"io"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// Errors returned by the dial path.
var (
	ErrClosed         = errors.New("transport: closed")
	ErrALPN           = errors.New("transport: peer did not negotiate " + ALPN)
	ErrInsecureConfig = errors.New("transport: TLSConfig must not set InsecureSkipVerify")
	ErrNoAddress      = errors.New("transport: target has no address for this transport")
	ErrUnknownKind    = errors.New("transport: unknown transport kind")
)

// WebSocketALPN is the only ALPN the WebSocket transport negotiates. WebSocket upgrades run over
// HTTP/1.1, so the relay's HTTPS server offers http/1.1, never ALPN.
const WebSocketALPN = "http/1.1"

// Flow-control windows. Stream windows match the yamux window; the connection window allows a
// few streams at full speed on a WAN link.
const (
	quicInitialStreamWindow     = 1 << 20
	quicMaxStreamWindow         = YamuxMaxStreamWindow
	quicInitialConnectionWindow = 4 << 20
	quicMaxConnectionWindow     = 32 << 20
	yamuxAcceptBacklog          = 1024
	yamuxStreamOpenTimeout      = 10 * time.Second
)

// QUICConfig returns the QUIC settings from docs/PROTOCOL.md section 8.1. A fresh value is
// returned on each call so that callers cannot change a shared configuration.
func QUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:                QUICKeepAlive,
		MaxIdleTimeout:                 QUICIdleTimeout,
		HandshakeIdleTimeout:           QUICHandshakeTimeout,
		MaxIncomingStreams:             MaxConcurrentStreamsPerMachine,
		InitialStreamReceiveWindow:     quicInitialStreamWindow,
		MaxStreamReceiveWindow:         quicMaxStreamWindow,
		InitialConnectionReceiveWindow: quicInitialConnectionWindow,
		MaxConnectionReceiveWindow:     quicMaxConnectionWindow,
	}
}

// YamuxConfig returns the yamux settings for the TCP and WebSocket transports (section 8.1).
// Logging goes nowhere: transport errors surface through the session's Done and the dial errors.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = YamuxKeepAlive
	cfg.MaxStreamWindowSize = YamuxMaxStreamWindow
	cfg.AcceptBacklog = yamuxAcceptBacklog
	cfg.StreamOpenTimeout = yamuxStreamOpenTimeout
	cfg.LogOutput = io.Discard
	return cfg
}

// clientTLSConfig derives the per-dial TLS configuration from base (the caller's client
// certificate and roots). base is never modified.
func clientTLSConfig(base *tls.Config, target Target) (*tls.Config, error) {
	if target.Host == "" {
		return nil, errors.New("transport: target has no host name")
	}
	var cfg *tls.Config
	if base != nil {
		if base.InsecureSkipVerify {
			return nil, ErrInsecureConfig
		}
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.ServerName = target.Host
	cfg.NextProtos = []string{ALPN}
	return cfg, nil
}

// CheckALPN rejects a TLS peer that did not negotiate the hsulab-connect/1 protocol.
func CheckALPN(state tls.ConnectionState) error {
	if state.NegotiatedProtocol != ALPN {
		return ErrALPN
	}
	return nil
}
