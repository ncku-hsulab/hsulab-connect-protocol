// Package noise wraps a Stream in the Noise IK handshake and transport encryption used
// by FORWARD, SSH and UDP data streams (protocol section 8.7, Q4).
//
// Pattern: Noise_IK_25519_ChaChaPoly_BLAKE2s. The initiator is the requester (a CLI device or a
// client machine) and knows the responder's static key from a signed document. The responder is
// the target machine. The initiator's static key is sent encrypted in the first message, so the
// responder learns who is asking before it answers; Authorize runs at that point and a refused
// peer receives nothing back.
//
// Prologue: both sides pass the canonical bytes of the StreamHeader that was sent in the clear
// before the handshake. A relay that rewrites any header field makes the first message fail to
// decrypt, so header swapping is detected by the handshake itself.
//
// Framing: every Noise message is preceded by a uint16 big-endian length. Transport messages carry
// at most MaxPlaintext bytes of payload. Each direction rekeys (Noise REKEY) after RekeyFrames
// frames; both peers count frames identically, so no rekey message is sent.
package noise

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	flynn "github.com/flynn/noise"
)

// ProtocolName is the Noise protocol name. It is fixed by the protocol; changing it is a new ALPN.
const ProtocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"

const (
	// KeySize is the length of an X25519 public or private key.
	KeySize = 32
	// tagSize is the ChaCha20-Poly1305 authentication tag length.
	tagSize = 16
	// MaxMessage is the largest Noise message the uint16 length prefix can carry.
	MaxMessage = 65535
	// MaxPlaintext is the payload bytes per transport message.
	MaxPlaintext = MaxMessage - tagSize
	// RekeyFrames is how many transport messages each direction sends or receives before it
	// rekeys. At MaxPlaintext per frame this is about 1 GiB of payload.
	RekeyFrames = 1 << 16
	// HandshakeTimeout bounds the handshake when the caller sets no deadline of its own.
	HandshakeTimeout = 10 * time.Second
)

// ErrRefused means the responder's Authorize callback rejected the initiator. The initiator sees
// the stream end before the second handshake message.
var ErrRefused = errors.New("noise: peer refused")

// ErrHandshake means a handshake message failed to authenticate, for example because the peer
// holds another static key, or the prologue differs.
var ErrHandshake = errors.New("noise: handshake failed")

// ErrMessageTooLarge means a frame does not fit the length prefix or exceeds MaxMessage.
var ErrMessageTooLarge = errors.New("noise: message too large")

// Stream is the byte stream a handshake runs over. transport.Stream satisfies it; it is declared here so
// that the package does not depend on the transports (the browser client runs it over a WebSocket).
type Stream interface {
	io.ReadWriteCloser
	// CloseWrite half-closes the stream.
	CloseWrite() error
	// SetDeadline sets the read and write deadline, as net.Conn does.
	SetDeadline(t time.Time) error
}

// StaticKey is an X25519 static key whose private half may live elsewhere, for example a non-extractable
// WebCrypto key: DH computes X25519(private, peerPublic) and must fail on an all-zero result, as X25519
// implementations do for low-order points. Keypair is a StaticKey that holds its private key.
type StaticKey interface {
	PublicKey() []byte
	DH(peerPublic []byte) ([]byte, error)
}

// Keypair is an X25519 static key.
type Keypair struct {
	Private []byte
	Public  []byte
}

// PublicKey returns the public key. It makes Keypair a StaticKey.
func (k Keypair) PublicKey() []byte { return bytes.Clone(k.Public) }

// DH computes X25519 with the private key.
func (k Keypair) DH(peerPublic []byte) ([]byte, error) {
	return flynn.DH25519.DH(k.Private, peerPublic)
}

// GenerateKeypair creates a fresh X25519 key pair.
func GenerateKeypair() (Keypair, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}

// KeypairFromPrivate derives the public key for a 32-byte X25519 private key.
func KeypairFromPrivate(private []byte) (Keypair, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return Keypair{}, fmt.Errorf("noise: private key: %w", err)
	}
	return Keypair{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}

// Authorize is called by the responder after it has decrypted the initiator's static key and
// before it sends the second message. A non-nil error refuses the handshake.
type Authorize func(initiatorStatic []byte) error

// Conn is an established, encrypted stream. Read and Write may run concurrently with each other;
// concurrent writers are serialized.
type Conn struct {
	stream Stream
	remote []byte

	writeMu sync.Mutex
	send    *flynn.CipherState
	recv    *flynn.CipherState
	sent    uint64
	recvd   uint64

	readBuf []byte
	readErr error
}

// RemoteStatic is the peer's authenticated X25519 static key.
func (c *Conn) RemoteStatic() []byte { return bytes.Clone(c.remote) }

// Initiate runs the initiator side over stream. remoteStatic is the responder's pinned key.
// prologue must be the same bytes the responder uses (the canonical StreamHeader).
func Initiate(ctx context.Context, stream Stream, local Keypair, remoteStatic, prologue []byte) (*Conn, error) {
	return InitiateWith(ctx, stream, local, remoteStatic, prologue)
}

// InitiateWith is Initiate with a static key whose private half may be held outside this process.
func InitiateWith(ctx context.Context, stream Stream, local StaticKey, remoteStatic, prologue []byte) (*Conn, error) {
	if len(remoteStatic) != KeySize {
		return nil, fmt.Errorf("noise: remote static key must be %d bytes", KeySize)
	}
	hs, err := newHandshake(true, local, remoteStatic, prologue)
	if err != nil {
		return nil, err
	}
	defer watchContext(ctx, stream)()
	if err := stream.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := writeMessage(stream, msg1); err != nil {
		return nil, err
	}
	msg2, err := readMessage(stream)
	if err != nil {
		return nil, refusedOr(err)
	}
	_, cs1, cs2, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	// Initiator sends with the first cipher state and receives with the second.
	return newConn(stream, hs.PeerStatic(), cs1, cs2), nil
}

// Respond runs the responder side over stream. It reads the initiator's first message, runs
// authorize on the initiator's static key, and only then answers.
func Respond(ctx context.Context, stream Stream, local Keypair, prologue []byte, authorize Authorize) (conn *Conn, err error) {
	hs, err := newHandshake(false, local, nil, prologue)
	if err != nil {
		return nil, err
	}
	// Any failure closes the stream, so the initiator sees the end at once instead of waiting.
	defer func() {
		if err != nil {
			_ = stream.Close()
		}
	}()
	defer watchContext(ctx, stream)()
	if err := stream.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	msg1, err := readMessage(stream)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	remote := hs.PeerStatic()
	if authorize != nil {
		if err := authorize(bytes.Clone(remote)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := writeMessage(stream, msg2); err != nil {
		return nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	// Responder sends with the second cipher state and receives with the first.
	return newConn(stream, remote, cs2, cs1), nil
}

func newHandshake(initiator bool, local StaticKey, remoteStatic, prologue []byte) (*flynn.HandshakeState, error) {
	dh := flynn.DH25519
	var static flynn.DHKey
	switch k := local.(type) {
	case Keypair:
		static = flynn.DHKey{Private: bytes.Clone(k.Private), Public: bytes.Clone(k.Public)}
	case nil:
		return nil, errors.New("noise: no static key")
	default:
		public := local.PublicKey()
		if len(public) != KeySize {
			return nil, fmt.Errorf("noise: static public key must be %d bytes", KeySize)
		}
		handle := make([]byte, KeySize)
		if _, err := rand.Read(handle); err != nil {
			return nil, err
		}
		dh = externalDH{static: local, handle: handle}
		static = flynn.DHKey{Private: handle, Public: public}
	}
	cs := flynn.NewCipherSuite(dh, flynn.CipherChaChaPoly, flynn.HashBLAKE2s)
	hs, err := flynn.NewHandshakeState(flynn.Config{
		CipherSuite:   cs,
		Pattern:       flynn.HandshakeIK,
		Initiator:     initiator,
		Prologue:      bytes.Clone(prologue),
		StaticKeypair: static,
		PeerStatic:    bytes.Clone(remoteStatic),
	})
	if err != nil {
		return nil, fmt.Errorf("noise: %w", err)
	}
	return hs, nil
}

// externalDH is X25519 where the static private key is held by a StaticKey. The handshake state carries a
// random per-handshake handle in place of that private key; a DH with the handle goes to the StaticKey, and
// every other DH (the ephemeral key, generated here) is computed locally. The name stays "25519", so the
// protocol name and every handshake byte are those of flynn.DH25519.
type externalDH struct {
	static StaticKey
	handle []byte
}

func (d externalDH) GenerateKeypair(rng io.Reader) (flynn.DHKey, error) {
	return flynn.DH25519.GenerateKeypair(rng)
}

func (d externalDH) DH(private, public []byte) ([]byte, error) {
	if subtle.ConstantTimeCompare(private, d.handle) == 1 {
		out, err := d.static.DH(public)
		if err != nil {
			return nil, err
		}
		if len(out) != KeySize || subtle.ConstantTimeCompare(out, make([]byte, KeySize)) == 1 {
			return nil, errors.New("noise: static DH result is not a valid X25519 shared secret")
		}
		return out, nil
	}
	return flynn.DH25519.DH(private, public)
}

func (d externalDH) DHLen() int     { return flynn.DH25519.DHLen() }
func (d externalDH) DHName() string { return flynn.DH25519.DHName() }

func newConn(stream Stream, remote []byte, send, recv *flynn.CipherState) *Conn {
	return &Conn{stream: stream, remote: remote, send: send, recv: recv}
}

// watchContext closes the stream if ctx ends during the handshake. The returned func stops the
// watch once the handshake has returned.
func watchContext(ctx context.Context, stream Stream) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// refusedOr maps a stream that ended before the second message to ErrRefused, since the
// responder closes without answering when it refuses.
func refusedOr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: stream closed before the responder answered", ErrRefused)
	}
	return err
}

// Read returns decrypted payload. A frame that fails authentication ends the connection.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.readBuf) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		if err := c.readFrame(); err != nil {
			c.readErr = err
		}
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *Conn) readFrame() error {
	if c.recvd > 0 && c.recvd%RekeyFrames == 0 {
		c.recv.Rekey()
	}
	ct, err := readMessage(c.stream)
	if err != nil {
		return err
	}
	pt, err := c.recv.Decrypt(nil, nil, ct)
	if err != nil {
		return fmt.Errorf("%w: frame does not authenticate", ErrHandshake)
	}
	c.recvd++
	c.readBuf = pt
	return nil
}

// Write encrypts p in frames of at most MaxPlaintext bytes.
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for written < len(p) {
		end := min(written+MaxPlaintext, len(p))
		if c.sent > 0 && c.sent%RekeyFrames == 0 {
			c.send.Rekey()
		}
		ct, err := c.send.Encrypt(nil, nil, p[written:end])
		if err != nil {
			return written, err
		}
		if err := writeMessage(c.stream, ct); err != nil {
			return written, err
		}
		c.sent++
		written = end
	}
	return written, nil
}

// CloseWrite half-closes the underlying stream.
func (c *Conn) CloseWrite() error { return c.stream.CloseWrite() }

// Close closes the underlying stream.
func (c *Conn) Close() error { return c.stream.Close() }

// SetDeadline sets the deadline on the underlying stream.
func (c *Conn) SetDeadline(t time.Time) error { return c.stream.SetDeadline(t) }

func writeMessage(w io.Writer, msg []byte) error {
	if len(msg) > MaxMessage {
		return ErrMessageTooLarge
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf, uint16(len(msg))) //nolint:gosec // bounded by MaxMessage above
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

func readMessage(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}
