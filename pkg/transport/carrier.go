package transport

import (
	"context"
	"net/netip"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// carrier is one live connection of a single transport: a QUIC connection, or a yamux session
// over TLS (TCP) or over a WebSocket. Session and Path are built on carriers.
type carrier interface {
	openStream(ctx context.Context) (Stream, error)
	acceptStream(ctx context.Context) (Stream, error)
	// done is closed when the carrier ends for any reason.
	done() <-chan struct{}
	close() error
}

// quicCarrier is a QUIC connection. Each stream is one bidirectional QUIC stream.
type quicCarrier struct{ conn *quic.Conn }

func (c quicCarrier) openStream(ctx context.Context) (Stream, error) {
	s, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return quicStream{s}, nil
}

func (c quicCarrier) acceptStream(ctx context.Context) (Stream, error) {
	s, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return quicStream{s}, nil
}

func (c quicCarrier) done() <-chan struct{} { return c.conn.Context().Done() }

func (c quicCarrier) close() error { return c.conn.CloseWithError(0, "closed") }

// yamuxCarrier is a yamux session over TLS (TCP) or over a WebSocket.
type yamuxCarrier struct{ sess *yamux.Session }

func (c yamuxCarrier) openStream(ctx context.Context) (Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := c.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	return yamuxStream{s}, nil
}

func (c yamuxCarrier) acceptStream(ctx context.Context) (Stream, error) {
	s, err := c.sess.AcceptStreamWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return yamuxStream{s}, nil
}

func (c yamuxCarrier) done() <-chan struct{} { return c.sess.CloseChan() }

func (c yamuxCarrier) close() error { return c.sess.Close() }

// quicStream adapts a QUIC stream to Stream. QUIC's Close only closes the write side, so Close
// also stops reading, which releases the stream in both directions.
type quicStream struct{ *quic.Stream }

var _ Stream = quicStream{}

func (s quicStream) CloseWrite() error { return s.Stream.Close() }

func (s quicStream) Close() error {
	err := s.Stream.Close()
	s.CancelRead(0)
	return err
}

// yamuxStream adapts a yamux stream to Stream. yamux Close is a half-close (FIN).
type yamuxStream struct{ *yamux.Stream }

var _ Stream = yamuxStream{}

func (s yamuxStream) CloseWrite() error { return s.Close() }

// session is a Session over a single carrier. The relay's listeners return these.
type session struct {
	kind   Kind
	c      carrier
	peer   string
	remote netip.AddrPort
}

var _ Session = (*session)(nil)

func (s *session) Kind() Kind { return s.kind }

func (s *session) OpenStream(ctx context.Context) (Stream, error) { return s.c.openStream(ctx) }

func (s *session) AcceptStream(ctx context.Context) (Stream, error) { return s.c.acceptStream(ctx) }

func (s *session) PeerKeyID() string { return s.peer }

// RemoteAddr is the peer address the listener recorded before the handshake.
func (s *session) RemoteAddr() netip.AddrPort { return s.remote }

func (s *session) Done() <-chan struct{} { return s.c.done() }

func (s *session) Close() error { return s.c.close() }

// NewQUICSession wraps an established QUIC connection as a server-side Session. A listener calls it
// after the client certificate has been verified. peer is that key ID, and remote the address the
// listener saw.
func NewQUICSession(conn *quic.Conn, peer string, remote netip.AddrPort) Session {
	return &session{kind: KindQUIC, c: quicCarrier{conn}, peer: peer, remote: remote}
}

// NewYamuxSession wraps a yamux session that runs over TLS (kind KindTCP) or over a WebSocket
// (kind KindWS) as a server-side Session. A listener calls it after the client certificate has been
// verified.
func NewYamuxSession(kind Kind, sess *yamux.Session, peer string, remote netip.AddrPort) Session {
	return &session{kind: kind, c: yamuxCarrier{sess}, peer: peer, remote: remote}
}
