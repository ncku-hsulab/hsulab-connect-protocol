package clientstream

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// OpenTimeout bounds an open sequence (hello, proof and handshake) when ctx has no earlier deadline.
const OpenTimeout = 2 * noise.HandshakeTimeout

// Request is one data stream to open.
type Request struct {
	// Header opens the stream. Requester must be what the relay will set: the device (CLI) or the terminal
	// key (browser), since the Noise prologue binds it.
	Header *controlv1.StreamHeader
	// Proof proves the requester to the target: links only for a device, links and the terminal key for a browser.
	Proof policy.RequesterProof
	// Static is the requester's X25519 Noise key. A browser passes a StaticKey that does DH in WebCrypto.
	Static noise.StaticKey
	// TargetNoise is the target machine's pinned X25519 key.
	TargetNoise []byte
}

// Signer signs with an Ed25519 key that may live outside this process (a WebCrypto key in a browser).
type Signer interface {
	Sign(message []byte) ([]byte, error)
}

// Open runs the device sequence on rw (a stream the relay already admitted): the StreamHeader, the requester
// proof, then the Noise IK initiator handshake. It returns the encrypted stream. On error rw is closed.
func Open(ctx context.Context, rw io.ReadWriteCloser, req Request) (*noise.Conn, error) {
	if err := req.check(); err != nil {
		_ = rw.Close()
		return nil, err
	}
	return run(ctx, rw, func(s noise.Stream) error {
		return WriteHeader(s, req.Header)
	}, req)
}

// OpenBrowser runs the browser sequence on rw (a WebSocket to the relay's browser endpoint, as a byte
// stream): it reads BrowserChallenge, signs it with signer (the terminal key) and sends BrowserHello, then
// the requester proof with the terminal key and the Noise IK initiator handshake. req.Header.Requester must name the terminal
// key as device key ID. On error rw is closed.
func OpenBrowser(ctx context.Context, rw io.ReadWriteCloser, req Request, signer Signer) (*noise.Conn, error) {
	if err := req.check(); err != nil {
		_ = rw.Close()
		return nil, err
	}
	keyID := req.Header.GetRequester().GetDeviceKeyId()
	if keyID == "" || req.Proof.Terminal == nil || signer == nil {
		_ = rw.Close()
		return nil, errors.New("clientstream: a browser stream needs the terminal key as requester, its proof and its signer")
	}
	return run(ctx, rw, func(s noise.Stream) error {
		challenge, err := ReadBrowserChallenge(s)
		if err != nil {
			return err
		}
		msg, err := BrowserAuthMessage(challenge.GetNonce(), req.Header)
		if err != nil {
			return err
		}
		sig, err := signer.Sign(msg)
		if err != nil {
			return fmt.Errorf("clientstream: sign browser hello: %w", err)
		}
		if len(sig) != ed25519.SignatureSize {
			return errors.New("clientstream: browser hello signature is not Ed25519")
		}
		header := proto.Clone(req.Header).(*controlv1.StreamHeader) //nolint:forcetypeassert // Clone of a StreamHeader is a StreamHeader
		header.Requester = nil
		return WriteBrowserHello(s, &controlv1.BrowserHello{TerminalKeyId: keyID, Signature: sig, Header: header})
	}, req)
}

func (req Request) check() error {
	if req.Header == nil {
		return errors.New("clientstream: no stream header")
	}
	if req.Static == nil {
		return errors.New("clientstream: no Noise static key")
	}
	if len(req.TargetNoise) != noise.KeySize {
		return fmt.Errorf("clientstream: target Noise key must be %d bytes", noise.KeySize)
	}
	if len(req.Proof.Links) == 0 {
		return errors.New("clientstream: no chain proof")
	}
	return nil
}

// run writes the opening (header or browser hello), the proof, and runs the handshake, all bounded by ctx
// and OpenTimeout.
func run(ctx context.Context, rw io.ReadWriteCloser, opening func(noise.Stream) error, req Request) (conn *noise.Conn, err error) {
	s := asStream(rw)
	ctx, cancel := context.WithTimeout(ctx, OpenTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer func() {
		if !stop() && err == nil {
			// ctx ended as the handshake finished and the stream is already closed.
			err = ctx.Err()
		}
		if err != nil {
			_ = s.Close()
			conn = nil
		}
	}()
	if err := opening(s); err != nil {
		return nil, err
	}
	if err := WriteRequesterProof(s, req.Proof); err != nil {
		return nil, err
	}
	prologue, err := Prologue(req.Header)
	if err != nil {
		return nil, err
	}
	return noise.InitiateWith(ctx, s, req.Static, req.TargetNoise, prologue)
}

// asStream adapts rw to noise.Stream. Half-close and deadlines are passed on when rw supports them and are
// no-ops otherwise (a browser WebSocket); ctx and OpenTimeout still bound the open.
func asStream(rw io.ReadWriteCloser) noise.Stream {
	if s, ok := rw.(noise.Stream); ok {
		return s
	}
	return rwStream{rw}
}

type rwStream struct{ io.ReadWriteCloser }

func (s rwStream) CloseWrite() error {
	if cw, ok := s.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s rwStream) SetDeadline(t time.Time) error {
	if d, ok := s.ReadWriteCloser.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}
