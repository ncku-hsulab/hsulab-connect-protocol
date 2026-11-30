package transport

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/hashicorp/yamux"
)

// dialTCP opens TLS 1.3 over TCP to addr and runs yamux on it. The relay sees the TLS stream
// through SNI passthrough, so the client certificate reaches the relay unchanged.
func dialTCP(ctx context.Context, addr string, tlsConf *tls.Config) (carrier, error) {
	if addr == "" {
		return nil, ErrNoAddress
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, tlsConf)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := CheckALPN(conn.ConnectionState()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	sess, err := yamux.Client(conn, YamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return yamuxCarrier{sess}, nil
}
