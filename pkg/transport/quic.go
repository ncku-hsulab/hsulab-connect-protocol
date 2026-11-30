package transport

import (
	"context"
	"crypto/tls"

	"github.com/quic-go/quic-go"
)

// dialQUIC opens a QUIC connection to addr and returns it as a carrier.
func dialQUIC(ctx context.Context, addr string, tlsConf *tls.Config) (carrier, error) {
	if addr == "" {
		return nil, ErrNoAddress
	}
	conn, err := quic.DialAddr(ctx, addr, tlsConf, QUICConfig())
	if err != nil {
		return nil, err
	}
	return quicCarrier{conn}, nil
}
