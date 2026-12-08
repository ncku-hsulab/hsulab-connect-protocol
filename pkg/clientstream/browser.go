package clientstream

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// The relay's browser endpoint (PROTOCOL.md 12.8): the relay sends BrowserChallenge, the browser answers
// BrowserHello, each as a uint32 big-endian length and protobuf bytes, then the stream continues with the
// requester proof and the Noise handshake.

// BrowserAuthContext prefixes the message a terminal key signs in BrowserHello.
const BrowserAuthContext = "hsulab.relay-browser/1\n"

// BrowserNonceSize is the length of BrowserChallenge.nonce.
const BrowserNonceSize = 32

// MaxBrowserFrame bounds a BrowserChallenge or BrowserHello frame: a header plus a key ID and a signature.
const MaxBrowserFrame = MaxHeader + 1024

// BrowserAuthMessage is what the terminal key signs: BrowserAuthContext ‖ nonce ‖ deterministic protobuf of
// h with requester cleared (the relay sets requester from the terminal key). target_machine_id is kept, so
// the signature binds the machine.
func BrowserAuthMessage(nonce []byte, h *controlv1.StreamHeader) ([]byte, error) {
	if h == nil {
		return nil, errors.New("browser hello has no header")
	}
	c := proto.Clone(h).(*controlv1.StreamHeader) //nolint:forcetypeassert // Clone of a StreamHeader is a StreamHeader
	c.Requester = nil
	header, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(BrowserAuthContext)+len(nonce)+len(header))
	msg = append(msg, BrowserAuthContext...)
	msg = append(msg, nonce...)
	return append(msg, header...), nil
}

// VerifyBrowserHello checks a hello against the challenge nonce the relay sent and the terminal key's raw
// Ed25519 public key from the feed: the key ID matches the key, the header is an SSH stream that names a
// machine, and the signature verifies. The relay still checks the key's state (known, not revoked, open
// window, expiry, user enabled) and that its machineId equals header.target_machine_id.
func VerifyBrowserHello(hello *controlv1.BrowserHello, nonce, publicKey []byte) error {
	if hello == nil || hello.GetHeader() == nil {
		return errors.New("browser hello has no header")
	}
	if len(nonce) != BrowserNonceSize {
		return fmt.Errorf("challenge nonce must be %d bytes", BrowserNonceSize)
	}
	if len(publicKey) != ed25519.PublicKeySize || policy.KeyIDFor(publicKey) != hello.GetTerminalKeyId() {
		return errors.New("browser hello names another terminal key")
	}
	h := hello.GetHeader()
	if h.GetKind() != controlv1.StreamHeader_KIND_SSH || h.GetTargetMachineId() == "" {
		return errors.New("a browser stream is SSH to one named machine")
	}
	msg, err := BrowserAuthMessage(nonce, h)
	if err != nil {
		return err
	}
	if len(hello.GetSignature()) != ed25519.SignatureSize || !ed25519.Verify(publicKey, msg, hello.GetSignature()) {
		return errors.New("browser hello signature does not verify")
	}
	return nil
}

// WriteBrowserChallenge writes a challenge frame (relay side).
func WriteBrowserChallenge(w io.Writer, c *controlv1.BrowserChallenge) error {
	return writeMessage(w, c, "browser challenge")
}

// ReadBrowserChallenge reads a challenge frame (browser side) and checks the nonce length.
func ReadBrowserChallenge(r io.Reader) (*controlv1.BrowserChallenge, error) {
	c := &controlv1.BrowserChallenge{}
	if err := readMessage(r, c, "browser challenge"); err != nil {
		return nil, err
	}
	if len(c.GetNonce()) != BrowserNonceSize {
		return nil, fmt.Errorf("challenge nonce must be %d bytes", BrowserNonceSize)
	}
	return c, nil
}

// WriteBrowserHello writes a hello frame (browser side).
func WriteBrowserHello(w io.Writer, h *controlv1.BrowserHello) error {
	return writeMessage(w, h, "browser hello")
}

// ReadBrowserHello reads a hello frame (relay side). Verify it with VerifyBrowserHello.
func ReadBrowserHello(r io.Reader) (*controlv1.BrowserHello, error) {
	h := &controlv1.BrowserHello{}
	if err := readMessage(r, h, "browser hello"); err != nil {
		return nil, err
	}
	return h, nil
}

func writeMessage(w io.Writer, m proto.Message, what string) error {
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	return writeFrame(w, data, MaxBrowserFrame, what)
}

func readMessage(r io.Reader, m proto.Message, what string) error {
	buf, err := readFrame(r, MaxBrowserFrame, what)
	if err != nil {
		return err
	}
	if err := proto.Unmarshal(buf, m); err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	return nil
}
