package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
)

// Callbacks is the page's side of a session. In the browser the key operations call WebCrypto and the
// events call the page; tests use Go keys.
//
// The key operations may block (they wait for a JS promise) and are only called from session goroutines.
// The events must not block. OnData and OnState are never called concurrently, and nothing is called after
// the StateClosed event.
type Callbacks interface {
	// SignHello signs the relay hello with the terminal key (Ed25519, 64 bytes).
	SignHello(message []byte) ([]byte, error)
	// NoiseDH is X25519 of the browser's Noise static key with peerPublic (32 bytes).
	NoiseDH(peerPublic []byte) ([]byte, error)
	// SSHSign signs SSH user authentication data with the SSH user key (Ed25519, 64 bytes).
	SSHSign(data []byte) ([]byte, error)
	OnData(p []byte)
	OnState(state, detail string)
	// OnLatency reports a keepalive round trip.
	OnLatency(d time.Duration)
}

// Transport is the WebSocket to the relay's browser endpoint as a byte stream (binary messages).
type Transport interface {
	io.ReadWriteCloser
	// CloseStatus reports how the socket closed; Known is false while it is open.
	CloseStatus() CloseStatus
}

// Dialer opens the WebSocket to url. It returns once the socket is open.
type Dialer func(ctx context.Context, url string) (Transport, error)

// helloSigner signs the relay hello through the callbacks and checks the result against the terminal key.
type helloSigner struct {
	cb  Callbacks
	key ed25519.PublicKey
}

func (s helloSigner) Sign(message []byte) ([]byte, error) {
	sig, err := s.cb.SignHello(message)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(s.key, message, sig) {
		return nil, errors.New("signHello returned no valid signature by the terminal key")
	}
	return sig, nil
}

// staticKey is the browser's Noise static key: the public half is known, DH runs in the callbacks.
type staticKey struct {
	cb     Callbacks
	public []byte
}

var _ noise.StaticKey = staticKey{}

func (k staticKey) PublicKey() []byte { return bytes.Clone(k.public) }

func (k staticKey) DH(peerPublic []byte) ([]byte, error) {
	out, err := k.cb.NoiseDH(bytes.Clone(peerPublic))
	if err != nil {
		return nil, fmt.Errorf("noiseDH: %w", err)
	}
	return out, nil
}

// sshKeySigner is the SSH user key: an Ed25519 public key whose signatures come from the callbacks.
type sshKeySigner struct {
	cb  Callbacks
	key ed25519.PublicKey
	pub ssh.PublicKey
}

func newSSHSigner(cb Callbacks, key ed25519.PublicKey, cert *ssh.Certificate) (ssh.Signer, error) {
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, sshKeySigner{cb: cb, key: key, pub: pub})
}

func (s sshKeySigner) PublicKey() ssh.PublicKey { return s.pub }

func (s sshKeySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.cb.SSHSign(bytes.Clone(data))
	if err != nil {
		return nil, fmt.Errorf("sshSign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(s.key, data, sig) {
		return nil, errors.New("sshSign returned no valid signature by the SSH key")
	}
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: sig}, nil
}
