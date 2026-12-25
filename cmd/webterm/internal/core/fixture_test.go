package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const (
	testUserID    = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	testMachineID = "11111111-2222-4333-8444-555555555555"
	testGrantID   = "owner"
	testSSHUser   = "alice"
	// testRPID is the relying party ID of the page (portal.hsulab.net in production).
	testRPID = "portal.hsulab.net"
)

// fixture holds every key of one terminal: the browser's (terminal, Noise, SSH user), the machine's
// (machine key, Noise, host key) and the SSH CA.
type fixture struct {
	terminalPub  ed25519.PublicKey
	terminalPriv ed25519.PrivateKey
	browserNoise noise.Keypair
	targetNoise  noise.Keypair
	machinePub   ed25519.PublicKey
	machinePriv  ed25519.PrivateKey
	// rootPub and rootPriv are the owner's chain root: the trust anchor of the genesis.
	rootPub    ed25519.PublicKey
	rootPriv   ed25519.PrivateKey
	hostSigner ssh.Signer
	caSigner   ssh.Signer
	userPub    ed25519.PublicKey
	userPriv   ed25519.PrivateKey
	cert       *ssh.Certificate
	proof      []byte
	hostKeys   []byte
	genesis    []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	f.terminalPub, f.terminalPriv = edKey(t)
	f.machinePub, f.machinePriv = edKey(t)
	f.rootPub, f.rootPriv = edKey(t)
	f.userPub, f.userPriv = edKey(t)
	var err error
	if f.browserNoise, err = noise.GenerateKeypair(); err != nil {
		t.Fatal(err)
	}
	if f.targetNoise, err = noise.GenerateKeypair(); err != nil {
		t.Fatal(err)
	}
	f.hostSigner = sshSigner(t)
	f.caSigner = sshSigner(t)
	f.cert = f.userCert(t, f.caSigner)
	f.proof = f.makeProof(t)
	f.hostKeys = signedHostKeys(t, testMachineID, f.machinePub, f.machinePriv, f.hostSigner.PublicKey())
	f.genesis = f.genesisBundle(t, nil)
	return f
}

// genesisBundle builds the enrollment approval bundle that installed version 1 of the machine policy (PROTOCOL.md
// 12.1a), as Portal does: the owner's chain (a root key, then the MACHINE link of the machine key and its Noise
// key), the genesis pinning the chain root, and one signature by the root. edit may change the genesis or the
// MACHINE link before they are signed. The result is the canonical envelope JSON.
func (f *fixture) genesisBundle(t *testing.T, edit func(*policy.MachinePolicy, *policy.DeviceLink)) []byte {
	t.Helper()
	return f.buildGenesis(t, nil, nil, "", edit)
}

// passkeyGenesisBundle is genesisBundle with a passkey in the owner's chain: the root adds the passkey, and the
// passkey, which holds the MACHINE link, signs the bundle. rpID is the relying party the assertion is made for.
func (f *fixture) passkeyGenesisBundle(t *testing.T, pk testPasskey, rpID string) []byte {
	t.Helper()
	return f.buildGenesis(t, &pk, nil, rpID, nil)
}

// buildGenesis builds the bundle. pk is the Passkey that signs it, if any. portal is the member key that adds this
// Passkey to the chain; without it the root adds it.
func (f *fixture) buildGenesis(t *testing.T, pk *testPasskey, portal ed25519.PrivateKey, rpID string, edit func(*policy.MachinePolicy, *policy.DeviceLink)) []byte {
	t.Helper()
	root, err := policy.NewEd25519Key(f.rootPub)
	if err != nil {
		t.Fatal(err)
	}
	rootNoise := make([]byte, 32)
	_, _ = rand.Read(rootNoise)
	rootLink := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUserID, ChainSeq: 0,
		NewKey: root.Ref("root"), NoiseKey: policy.EncodeBase64URL(rootNoise), Label: "root",
	}
	rootPayload, err := jcs.Marshal(rootLink)
	if err != nil {
		t.Fatal(err)
	}
	rootSig, err := policy.SignEd25519(root, f.rootPriv, rootPayload)
	if err != nil {
		t.Fatal(err)
	}
	links := []policy.Envelope{policy.NewEnvelope(rootPayload, rootSig)}
	head := policy.HashBase64URL(rootPayload)
	if pk != nil {
		add := policy.DeviceLink{
			Type: policy.TypeDeviceLink, UserID: testUserID, ChainSeq: 1, PrevHash: head,
			NewKey: pk.pin.Ref("passkey"), Label: "passkey",
		}
		payload, err := jcs.Marshal(add)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(root, f.rootPriv, payload)
		if err != nil {
			t.Fatal(err)
		}
		if portal != nil {
			sig = policy.SignPortalLink(portal, payload)
		}
		links = append(links, policy.NewEnvelope(payload, sig))
		head = policy.HashBase64URL(payload)
	}
	machine, err := policy.NewEd25519Key(f.machinePub)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUserID, ChainSeq: uint64(len(links)), PrevHash: head,
		NewKey: machine.Ref("machine"), NoiseKey: policy.EncodeBase64URL(f.targetNoise.Public), Label: "machine",
		Kind: policy.KindMachine,
	}
	g := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: testMachineID, MachineKeyID: machine.ID,
		NoiseKeyID: policy.KeyIDFor(f.targetNoise.Public), OwnerUserID: testUserID, Version: 1, Kind: "PERSONAL",
		Signers:       []policy.SignerChain{{UserID: testUserID, RootKeyID: root.ID}},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{}, Grants: []policy.Grant{},
		IssuedAt: policy.NewTimestamp(time.Now().Add(-time.Hour)),
	}
	if edit != nil {
		edit(&g, &link)
	}
	payload, err := policy.NewApprovalPayload(g, link)
	if err != nil {
		t.Fatal(err)
	}
	var sig policy.Signature
	if pk != nil {
		sig = pk.assert(t, payload, rpID)
	} else if sig, err = policy.SignEd25519(root, f.rootPriv, payload); err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: links}}
	out, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func edKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sshSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv := edKey(t)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) userCert(t *testing.T, ca ssh.Signer) *ssh.Certificate {
	t.Helper()
	pub, err := ssh.NewPublicKey(f.userPub)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: testUserID + ":owner:1", ValidPrincipals: []string{testSSHUser},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: ssh.CertTimeInfinity,
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

// signEnvelope signs doc (JCS) with a fresh Ed25519 key. The target in these tests does not verify proof
// signatures; the shapes are real.
func signEnvelope(t *testing.T, doc any, pub ed25519.PublicKey, priv ed25519.PrivateKey) policy.Envelope {
	t.Helper()
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pk, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}

func (f *fixture) makeProof(t *testing.T) []byte {
	t.Helper()
	signerPub, signerPriv := edKey(t)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	now := time.Now()
	doc := policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: testUserID, MachineID: testMachineID,
		PublicKey: policy.EncodeBase64URL(f.terminalPub), KeyID: policy.KeyIDFor(f.terminalPub),
		NoiseKey: policy.EncodeBase64URL(f.browserNoise.Public), NoiseKeyID: policy.KeyIDFor(f.browserNoise.Public),
		Label: "Test terminal", Nonce: policy.EncodeBase64URL(nonce),
		IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour)),
	}
	terminal := signEnvelope(t, doc, signerPub, signerPriv)
	link := signEnvelope(t, map[string]string{"type": "test-link"}, signerPub, signerPriv)
	data, err := policy.MarshalRequesterProof(policy.RequesterProof{Links: []policy.Envelope{link}, Terminal: &terminal})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// signedHostKeys builds the document the way hsulabd does.
func signedHostKeys(t *testing.T, machineID string, pub ed25519.PublicKey, priv ed25519.PrivateKey, keys ...ssh.PublicKey) []byte {
	t.Helper()
	doc := policy.HostKeys{Type: policy.TypeHostKeys, MachineID: machineID, IssuedAt: policy.NewTimestamp(time.Now())}
	doc.HostKeys = []policy.HostKeyEntry{}
	for _, k := range keys {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
		doc.HostKeys = append(doc.HostKeys, policy.HostKeyEntry{Algorithm: k.Type(), PublicKey: line})
	}
	env, err := signEnvelope(t, doc, pub, priv).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func (f *fixture) config(relayURL string) Config {
	return Config{
		RelayURL: relayURL, UserID: testUserID, MachineID: testMachineID, GrantID: testGrantID,
		TerminalKeyID: policy.KeyIDFor(f.terminalPub), Proof: string(f.proof),
		TargetNoiseKey:   policy.EncodeBase64URL(f.targetNoise.Public),
		MachinePublicKey: policy.EncodeBase64URL(f.machinePub), GenesisKeyID: policy.KeyIDFor(f.machinePub),
		Genesis: string(f.genesis), TrustAnchors: []string{policy.KeyIDFor(f.rootPub)}, RPID: testRPID,
		HostKeys: string(f.hostKeys), SSHUser: testSSHUser,
		SSHCertificate: string(ssh.MarshalAuthorizedKey(f.cert)), SSHPublicKey: policy.EncodeBase64URL(f.userPub),
		NoisePublicKey: policy.EncodeBase64URL(f.browserNoise.Public), Cols: 80, Rows: 24,
	}
}

// goCallbacks are Callbacks with Go keys, recording the events.
type goCallbacks struct {
	f *fixture

	mu      sync.Mutex
	data    bytes.Buffer
	states  []string
	latency int
	changed chan struct{}
}

func newGoCallbacks(f *fixture) *goCallbacks {
	return &goCallbacks{f: f, changed: make(chan struct{}, 1)}
}

func (c *goCallbacks) SignHello(m []byte) ([]byte, error) {
	return ed25519.Sign(c.f.terminalPriv, m), nil
}
func (c *goCallbacks) NoiseDH(p []byte) ([]byte, error) { return c.f.browserNoise.DH(p) }
func (c *goCallbacks) SSHSign(d []byte) ([]byte, error) { return ed25519.Sign(c.f.userPriv, d), nil }

func (c *goCallbacks) OnData(p []byte) {
	c.mu.Lock()
	c.data.Write(p)
	c.mu.Unlock()
	c.notify()
}

func (c *goCallbacks) OnState(state, detail string) {
	c.mu.Lock()
	if detail != "" {
		state += ":" + detail
	}
	c.states = append(c.states, state)
	c.mu.Unlock()
	c.notify()
}

func (c *goCallbacks) OnLatency(time.Duration) {
	c.mu.Lock()
	c.latency++
	c.mu.Unlock()
	c.notify()
}

func (c *goCallbacks) notify() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

// waitUntil waits for cond (checked under the lock) or fails after 10 s.
func (c *goCallbacks) waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		c.mu.Lock()
		ok := cond()
		c.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-c.changed:
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			c.mu.Lock()
			defer c.mu.Unlock()
			t.Fatalf("timed out waiting for %s; states %v, data %q", what, c.states, c.data.String())
		}
	}
}

func (c *goCallbacks) waitState(t *testing.T, state string) {
	t.Helper()
	c.waitUntil(t, "state "+state, func() bool {
		for _, s := range c.states {
			if s == state {
				return true
			}
		}
		return false
	})
}

func (c *goCallbacks) waitData(t *testing.T, substr string) {
	t.Helper()
	c.waitUntil(t, "output "+substr, func() bool { return strings.Contains(c.data.String(), substr) })
}

func (c *goCallbacks) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.states...)
}

// hostWS is the host's Transport: coder/websocket over TCP, reporting the close status like a browser
// (1006 when the socket ends without a close frame).
type hostWS struct {
	nc net.Conn

	mu     sync.Mutex
	local  bool
	status CloseStatus
}

func dialHost(ctx context.Context, url string) (Transport, error) {
	c, _, err := websocket.Dial(ctx, url, nil) //nolint:bodyclose // coder/websocket closes the body on success
	if err != nil {
		return nil, err
	}
	return &hostWS{nc: websocket.NetConn(context.Background(), c, websocket.MessageBinary)}, nil
}

func (h *hostWS) Read(p []byte) (int, error) {
	n, err := h.nc.Read(p)
	if err != nil {
		h.record(err)
	}
	return n, err
}

func (h *hostWS) Write(p []byte) (int, error) { return h.nc.Write(p) }

func (h *hostWS) Close() error {
	h.mu.Lock()
	h.local = true
	h.mu.Unlock()
	return h.nc.Close()
}

func (h *hostWS) record(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.status.Known || h.local {
		return
	}
	var ce websocket.CloseError
	switch {
	case errors.As(err, &ce):
		h.status = CloseStatus{Known: true, Code: int(ce.Code), Reason: ce.Reason}
	case err == io.EOF: //nolint:errorlint // NetConn returns bare io.EOF for a close frame of 1000 or 1001 only
		h.status = CloseStatus{Known: true, Code: CloseNormal}
	default:
		h.status = CloseStatus{Known: true, Code: 1006}
	}
}

func (h *hostWS) CloseStatus() CloseStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.status
}
