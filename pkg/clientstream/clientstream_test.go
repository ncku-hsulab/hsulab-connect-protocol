package clientstream

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Golden bytes for the header and device proof below, as hsulab-cli internal/daemon/forward/wire.go must write
// them (WriteHeader, Prologue, and the requester proof object {"links": [...]}). This package must keep
// writing exactly these bytes.
const (
	goldenHeader   = "000000a2080320162a6f0a2435613965326234312d306337642d346633652d386236352d31643263336534663561363012477368613235363a3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303132056f776e65723a2437643166346335322d336138652d346236642d396332312d356530613866326239643130"
	goldenPrologue = "080320162a6f0a2435613965326234312d306337642d346633652d386236352d31643263336534663561363012477368613235363a3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303132056f776e6572"
	goldenProof    = "0000006d7b226c696e6b73223a5b7b227061796c6f6164223a2265794a68496a6f786651222c227369676e617475726573223a5b7b2274797065223a2265643235353139222c226b65794964223a227368613235363a6162222c227369676e6174757265223a2263326c6e227d5d7d5d7d"
)

const (
	testUser    = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	testMachine = "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10"
	testDevice  = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
)

var goldenLinks = []policy.Envelope{{Payload: "eyJhIjoxfQ", Signatures: []policy.Signature{{Type: "ed25519", KeyID: "sha256:ab", Signature: "c2ln"}}}}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func TestWireBytesMatchHsulabCLI(t *testing.T) {
	hdr := NewSSHHeader(testUser, testDevice, testMachine, "owner", "")
	var b bytes.Buffer
	if err := WriteHeader(&b, hdr); err != nil {
		t.Fatal(err)
	}
	if hexOf(b.Bytes()) != goldenHeader {
		t.Fatalf("header bytes differ: %x", b.Bytes())
	}
	p, err := Prologue(hdr)
	if err != nil || hexOf(p) != goldenPrologue {
		t.Fatalf("prologue differs: %x %v", p, err)
	}
	b.Reset()
	if err := WriteRequesterProof(&b, policy.RequesterProof{Links: goldenLinks}); err != nil || hexOf(b.Bytes()) != goldenProof {
		t.Fatalf("device proof bytes differ: %x %v", b.Bytes(), err)
	}

	// Reading back.
	raw, _ := hex.DecodeString(goldenHeader)
	got, err := ReadHeader(bytes.NewReader(raw))
	if err != nil || !proto.Equal(got, hdr) {
		t.Fatalf("ReadHeader: %v %v", got, err)
	}
	raw, _ = hex.DecodeString(goldenProof)
	rp, err := ReadRequesterProof(bytes.NewReader(raw))
	if err != nil || len(rp.Links) != 1 || rp.Links[0].Payload != "eyJhIjoxfQ" || rp.Terminal != nil || rp.Delegation != nil {
		t.Fatalf("ReadRequesterProof: %v %v", rp, err)
	}
}

func TestFrameLimits(t *testing.T) {
	big := &controlv1.StreamHeader{Service: string(bytes.Repeat([]byte("a"), MaxHeader))}
	if err := WriteHeader(io.Discard, big); err == nil {
		t.Fatal("oversize header written")
	}
	// A length over the limit is refused before the body is read.
	if _, err := ReadHeader(bytes.NewReader([]byte{0, 0, 0x40, 1})); err == nil {
		t.Fatal("oversize header read")
	}
	if _, err := ReadRequesterProof(bytes.NewReader([]byte{0, 0x04, 0, 1})); err == nil {
		t.Fatal("oversize proof read")
	}
	if _, err := ReadBrowserHello(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff})); err == nil {
		t.Fatal("oversize hello read")
	}
}

// plainRWC hides net.Conn's deadlines and half-close: the open must work over any io.ReadWriteCloser.
type plainRWC struct{ c net.Conn }

func (p plainRWC) Read(b []byte) (int, error)  { return p.c.Read(b) }
func (p plainRWC) Write(b []byte) (int, error) { return p.c.Write(b) }
func (p plainRWC) Close() error                { return p.c.Close() }

type pipeStream struct{ net.Conn }

func (p pipeStream) CloseWrite() error { return p.Close() }

func mustKeypair(t *testing.T) noise.Keypair {
	t.Helper()
	k, err := noise.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// target is the responder half as hsulabd runs it after the relay: header, proof, Noise.
func target(t *testing.T, s noise.Stream, key noise.Keypair) (*controlv1.StreamHeader, policy.RequesterProof, *noise.Conn, error) {
	t.Helper()
	h, err := ReadHeader(s)
	if err != nil {
		return nil, policy.RequesterProof{}, nil, err
	}
	p, err := ReadRequesterProof(s)
	if err != nil {
		return nil, policy.RequesterProof{}, nil, err
	}
	prologue, err := Prologue(h)
	if err != nil {
		return nil, policy.RequesterProof{}, nil, err
	}
	conn, err := noise.Respond(context.Background(), s, key, prologue, nil)
	return h, p, conn, err
}

func TestOpenOverPlainReadWriteCloser(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	device, machine := mustKeypair(t), mustKeypair(t)
	hdr := NewSSHHeader(testUser, testDevice, testMachine, "owner", "")

	var wg sync.WaitGroup
	var (
		gotHeader *controlv1.StreamHeader
		gotProof  policy.RequesterProof
		res       *noise.Conn
		resErr    error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotHeader, gotProof, res, resErr = target(t, pipeStream{b}, machine)
	}()
	conn, err := Open(context.Background(), plainRWC{a}, Request{Header: hdr, Proof: policy.RequesterProof{Links: goldenLinks}, Static: device, TargetNoise: machine.Public})
	wg.Wait()
	if err != nil || resErr != nil {
		t.Fatalf("open %v, target %v", err, resErr)
	}
	if !proto.Equal(gotHeader, hdr) || len(gotProof.Links) != 1 || gotProof.Terminal != nil {
		t.Fatalf("target saw %v %v", gotHeader, gotProof)
	}
	if !bytes.Equal(res.RemoteStatic(), device.Public) {
		t.Fatal("target authenticated another key")
	}
	go func() { _, _ = conn.Write([]byte("SSH-2.0-x\r\n")) }()
	line := make([]byte, 11)
	if _, err := io.ReadFull(res, line); err != nil || string(line) != "SSH-2.0-x\r\n" {
		t.Fatalf("read %q %v", line, err)
	}
}

func TestOpenRefusesIncompleteRequest(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	_, err := Open(context.Background(), plainRWC{a}, Request{Header: NewSSHHeader(testUser, testDevice, testMachine, "owner", ""), Static: mustKeypair(t), TargetNoise: make([]byte, 32)})
	if err == nil {
		t.Fatal("opened without a proof")
	}
	if _, werr := a.Write([]byte{1}); werr == nil {
		t.Fatal("stream left open after a refused request")
	}
}

// webCryptoKeys stand in for the browser's non-extractable keys: the handshake and hello see only these calls.
type webSigner struct{ priv ed25519.PrivateKey }

func (w webSigner) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(w.priv, msg), nil }

type webNoise struct{ k noise.Keypair }

func (w webNoise) PublicKey() []byte              { return w.k.PublicKey() }
func (w webNoise) DH(peer []byte) ([]byte, error) { return w.k.DH(peer) }

// relay plays the relay's browser endpoint, then forwards to the target as the relay does: it verifies the
// hello, sets requester from the terminal key, strips target_machine_id, and writes the header to the target.
func relay(t *testing.T, browser, toTarget noise.Stream, terminalPublic []byte) error {
	t.Helper()
	nonce := make([]byte, BrowserNonceSize)
	_, _ = rand.Read(nonce)
	if err := WriteBrowserChallenge(browser, &controlv1.BrowserChallenge{Nonce: nonce, ServerTimeUnixMs: 1}); err != nil {
		return err
	}
	hello, err := ReadBrowserHello(browser)
	if err != nil {
		return err
	}
	if err := VerifyBrowserHello(hello, nonce, terminalPublic); err != nil {
		return err
	}
	h := proto.Clone(hello.GetHeader()).(*controlv1.StreamHeader) //nolint:forcetypeassert // test
	h.Requester = &controlv1.Requester{UserId: testUser, DeviceKeyId: hello.GetTerminalKeyId()}
	h.TargetMachineId = ""
	if err := WriteHeader(toTarget, h); err != nil {
		return err
	}
	go func() { _, _ = io.Copy(toTarget, browser) }()
	go func() { _, _ = io.Copy(browser, toTarget) }()
	return nil
}

func TestOpenBrowserThroughRelay(t *testing.T) {
	bw, rb := net.Pipe() // browser ↔ relay
	rt, tg := net.Pipe() // relay ↔ target
	t.Cleanup(func() { _ = bw.Close(); _ = rb.Close(); _ = rt.Close(); _ = tg.Close() })
	terminalPublic, terminalPriv, _ := ed25519.GenerateKey(rand.Reader)
	terminalID := policy.KeyIDFor(terminalPublic)
	browserNoise, machine := mustKeypair(t), mustKeypair(t)
	terminalEnv := policy.Envelope{Payload: "eyJ0IjoxfQ", Signatures: []policy.Signature{{Type: policy.KeyTypeWebAuthn, KeyID: "sha256:cd", Signature: "c2ln"}}}

	var wg sync.WaitGroup
	var relayErr, targetErr error
	var gotHeader *controlv1.StreamHeader
	var gotProof policy.RequesterProof
	var res *noise.Conn
	wg.Add(2)
	go func() { defer wg.Done(); relayErr = relay(t, pipeStream{rb}, pipeStream{rt}, terminalPublic) }()
	go func() { defer wg.Done(); gotHeader, gotProof, res, targetErr = target(t, pipeStream{tg}, machine) }()

	req := Request{
		Header:      NewSSHHeader(testUser, terminalID, testMachine, "g-1", ""),
		Proof:       policy.RequesterProof{Links: goldenLinks, Terminal: &terminalEnv},
		Static:      webNoise{browserNoise},
		TargetNoise: machine.Public,
	}
	conn, err := OpenBrowser(context.Background(), plainRWC{bw}, req, webSigner{terminalPriv})
	wg.Wait()
	if err != nil || relayErr != nil || targetErr != nil {
		t.Fatalf("browser %v, relay %v, target %v", err, relayErr, targetErr)
	}
	if gotHeader.GetRequester().GetDeviceKeyId() != terminalID || gotHeader.GetTargetMachineId() != "" || gotProof.Terminal == nil {
		t.Fatalf("target saw %v %v", gotHeader, gotProof)
	}
	if !bytes.Equal(res.RemoteStatic(), browserNoise.Public) {
		t.Fatal("target authenticated another key")
	}
	go func() { _, _ = conn.Write([]byte("hi")) }()
	got := make([]byte, 2)
	if _, err := io.ReadFull(res, got); err != nil || string(got) != "hi" {
		t.Fatalf("read %q %v", got, err)
	}
}

func TestVerifyBrowserHello(t *testing.T) {
	public, priv, _ := ed25519.GenerateKey(rand.Reader)
	nonce := bytes.Repeat([]byte{7}, BrowserNonceSize)
	hdr := NewSSHHeader(testUser, policy.KeyIDFor(public), testMachine, "g-1", "")
	msg, err := BrowserAuthMessage(nonce, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(msg, []byte("hsulab.relay-browser/1\n"+string(nonce))) {
		t.Fatal("auth message prefix")
	}
	hello := func(mutate func(*controlv1.BrowserHello)) *controlv1.BrowserHello {
		h := &controlv1.BrowserHello{TerminalKeyId: policy.KeyIDFor(public), Signature: ed25519.Sign(priv, msg), Header: proto.Clone(hdr).(*controlv1.StreamHeader)} //nolint:forcetypeassert // test
		if mutate != nil {
			mutate(h)
		}
		return h
	}
	if err := VerifyBrowserHello(hello(nil), nonce, public); err != nil {
		t.Fatalf("valid hello: %v", err)
	}
	// Requester is not signed: the relay sets it.
	if err := VerifyBrowserHello(hello(func(h *controlv1.BrowserHello) { h.Header.Requester = nil }), nonce, public); err != nil {
		t.Fatalf("hello without requester: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		h      *controlv1.BrowserHello
		nonce  []byte
		public []byte
	}{
		"another machine": {hello(func(h *controlv1.BrowserHello) { h.Header.TargetMachineId = "9c3d7e10-6b2a-4d8f-a4c1-2e3f4a5b6c70" }), nonce, public},
		"another grant":   {hello(func(h *controlv1.BrowserHello) { h.Header.GrantId = "owner" }), nonce, public},
		"forward kind":    {hello(func(h *controlv1.BrowserHello) { h.Header.Kind = controlv1.StreamHeader_KIND_FORWARD }), nonce, public},
		"no machine":      {hello(func(h *controlv1.BrowserHello) { h.Header.TargetMachineId = "" }), nonce, public},
		"no header":       {hello(func(h *controlv1.BrowserHello) { h.Header = nil }), nonce, public},
		"another nonce":   {hello(nil), bytes.Repeat([]byte{8}, BrowserNonceSize), public},
		"short nonce":     {hello(nil), nonce[:16], public},
		"another key":     {hello(nil), nonce, other},
		"key ID mismatch": {hello(func(h *controlv1.BrowserHello) { h.TerminalKeyId = policy.KeyIDFor(other) }), nonce, public},
		"short signature": {hello(func(h *controlv1.BrowserHello) { h.Signature = h.Signature[:63] }), nonce, public},
	} {
		if err := VerifyBrowserHello(c.h, c.nonce, c.public); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpenBrowserNeedsTerminalProof(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	_, err := OpenBrowser(context.Background(), plainRWC{a}, Request{
		Header: NewSSHHeader(testUser, testDevice, testMachine, "owner", ""), Proof: policy.RequesterProof{Links: goldenLinks},
		Static: mustKeypair(t), TargetNoise: make([]byte, 32),
	}, webSigner{})
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("opened a browser stream without a terminal key: %v", err)
	}
}

// The SSH account is part of the prologue: a relay that dropped or changed it makes the handshake fail, so a target
// never records an account the client did not send (v0.20.0).
func TestPrologueBindsSSHAccount(t *testing.T) {
	with := NewSSHHeader(testUser, testDevice, testMachine, "admin", "root")
	if with.GetSshAccount() != "root" {
		t.Fatalf("header account %q", with.GetSshAccount())
	}
	a, err := Prologue(with)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Prologue(NewSSHHeader(testUser, testDevice, testMachine, "admin", "bob"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Prologue(NewSSHHeader(testUser, testDevice, testMachine, "admin", ""))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("prologue does not bind ssh_account")
	}
}

// TestPrologueMatchesADaemonWithoutSSHAccount: a daemon built before v0.20.0 reads ssh_account as an unknown field,
// keeps it, and marshals it back last, so its prologue equals the client's. A bound tunnel to an older daemon still
// opens (unbound there); only a relay that rebuilds the header without the field would break it (Welcome.ssh_account).
func TestPrologueMatchesADaemonWithoutSSHAccount(t *testing.T) {
	h := NewSSHHeader(testUser, testDevice, testMachine, "admin", "root")
	want, err := Prologue(h)
	if err != nil {
		t.Fatal(err)
	}
	// What an older daemon holds: the header without the field, the field's bytes kept as unknown.
	full, err := proto.Marshal(&controlv1.StreamHeader{SshAccount: "root"})
	if err != nil {
		t.Fatal(err)
	}
	old := proto.Clone(h).(*controlv1.StreamHeader) //nolint:forcetypeassert // Clone of a StreamHeader
	old.SshAccount = ""
	old.ProtoReflect().SetUnknown(full)
	got, err := Prologue(old)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("prologue differs on a daemon without ssh_account:\n%x\n%x", got, want)
	}
}
