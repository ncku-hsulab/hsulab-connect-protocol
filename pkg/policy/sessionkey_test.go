package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

func testSessionKey(t *testing.T) (*ecdsa.PrivateKey, PinnedKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := NewP256Key(point)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pin
}

func signP256(t *testing.T, priv *ecdsa.PrivateKey, pin PinnedKey, payload []byte) Signature {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return Signature{Type: KeyTypeP256, KeyID: pin.ID, Signature: EncodeBase64URL(raw)}
}

// A session key never becomes a chain member: a device link it signs is refused even when the key is
// handed to AcceptLink as if it were trusted, because chain links are verified against chain members only.
func TestSessionKeyNeverSignsAChainLink(t *testing.T) {
	rootPriv, root := testKey(t, 1)
	_, added := testKey(t, 2)
	user := "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	link0, _ := jcs.Marshal(DeviceLink{Type: TypeDeviceLink, UserID: user, ChainSeq: 0, NewKey: root.Ref("root"), NoiseKey: EncodeBase64URL(make([]byte, 32)), Label: "root"})
	sig0, _ := SignEd25519(root, rootPriv, link0)
	_, next, err := NewDeviceChain(user).AcceptLink(NewEnvelope(link0, sig0), Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	sessionPriv, session := testSessionKey(t)
	link1, _ := jcs.Marshal(DeviceLink{Type: TypeDeviceLink, UserID: user, ChainSeq: 1, PrevHash: next.HeadHash, NewKey: added.Ref("new"), NoiseKey: EncodeBase64URL(make([]byte, 32)), Label: "new"})
	_, _, err = next.AcceptLink(NewEnvelope(link1, signP256(t, sessionPriv, session, link1)), Verifier{})
	if CodeOf(err) != CodeSignerNotInPreviousSet {
		t.Fatalf("a session key signed a chain link: %v", err)
	}
}

func TestParseSessionKeyRules(t *testing.T) {
	_, pin := testSessionKey(t)
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	doc := func(mutate func(*SessionKeyDoc)) []byte {
		d := SessionKeyDoc{
			Type: TypeSessionKey, PublicKey: EncodeBase64URL(pin.Public), KeyID: pin.ID, Label: "Safari · MacBook",
			Nonce: EncodeBase64URL(make([]byte, 32)), IssuedAt: NewTimestamp(at), ExpiresAt: NewTimestamp(at.Add(MaxSessionKeyLifetime)),
		}
		if mutate != nil {
			mutate(&d)
		}
		raw, _ := jcs.Marshal(d)
		return raw
	}
	if _, key, err := ParseSessionKey(doc(nil)); err != nil || key.ID != pin.ID || key.Type != KeyTypeP256 {
		t.Fatalf("valid document refused: %v", err)
	}
	for name, mutate := range map[string]func(*SessionKeyDoc){
		"longer than 30 days":  func(d *SessionKeyDoc) { d.ExpiresAt = NewTimestamp(at.Add(MaxSessionKeyLifetime + time.Second)) },
		"keyId of another key": func(d *SessionKeyDoc) { d.KeyID = KeyIDFor([]byte("other")) },
		"control character":    func(d *SessionKeyDoc) { d.Label = "a\u202eb" },
		"short nonce":          func(d *SessionKeyDoc) { d.Nonce = EncodeBase64URL(make([]byte, 8)) },
		"expires before issue": func(d *SessionKeyDoc) { d.ExpiresAt = d.IssuedAt },
		"not a point":          func(d *SessionKeyDoc) { d.PublicKey = EncodeBase64URL(make([]byte, 65)) },
	} {
		if _, _, err := ParseSessionKey(doc(mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHighRiskClassifier(t *testing.T) {
	user := Grantee{Type: "user", ID: "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60", ChainRootKeyID: "sha256:aa"}
	base := MachinePolicy{
		Signers:       []SignerChain{{UserID: user.ID, RootKeyID: "sha256:aa"}},
		AdminsAllowed: AdminsAllowed{SSHAccounts: []string{}},
		SSH:           SSHPolicy{Enabled: true, AccountMap: []AccountMap{}, SharedServer: SharedServer{Groups: []string{}}},
		Grants:        []Grant{{ID: "g1", Grantee: user, Permissions: []string{"VIEW"}, SSHAccounts: []string{}}},
	}
	clone := func(mutate func(*MachinePolicy)) MachinePolicy {
		next := base
		next.Grants = append([]Grant{}, base.Grants...)
		next.Signers = append([]SignerChain{}, base.Signers...)
		mutate(&next)
		return next
	}
	low := map[string]MachinePolicy{
		"same": base,
		"share without SSH": clone(func(p *MachinePolicy) {
			p.Grants = append(p.Grants, Grant{ID: "g2", Grantee: user, Permissions: []string{"VIEW", "FORWARD"}})
		}),
		"remove a grant": clone(func(p *MachinePolicy) { p.Grants = nil }),
		"turn SSH off":   clone(func(p *MachinePolicy) { p.SSH.Enabled = false }),
	}
	for name, next := range low {
		if HighRisk(&base, next) {
			t.Errorf("%s counted as high-risk", name)
		}
	}
	high := map[string]MachinePolicy{
		"grant SSH": clone(func(p *MachinePolicy) {
			p.Grants = append(p.Grants, Grant{ID: "g2", Grantee: user, Permissions: []string{"SSH"}})
		}),
		"SSH on a grant":   clone(func(p *MachinePolicy) { p.Grants[0].Permissions = []string{"VIEW", "SSH"} }),
		"account on grant": clone(func(p *MachinePolicy) { p.Grants[0].SSHAccounts = []string{"lin"} }),
		"add a signer": clone(func(p *MachinePolicy) {
			p.Signers = append(p.Signers, SignerChain{UserID: "x", RootKeyID: "sha256:bb"})
		}),
		"admins tunnel":  clone(func(p *MachinePolicy) { p.AdminsAllowed.Tunnel = true }),
		"admins account": clone(func(p *MachinePolicy) { p.AdminsAllowed.SSHAccounts = []string{"root"} }),
		"account map":    clone(func(p *MachinePolicy) { p.SSH.AccountMap = []AccountMap{{Grantee: user, Accounts: []string{"lin"}}} }),
		"shared server":  clone(func(p *MachinePolicy) { p.SSH.SharedServer.Enabled = true }),
		"portal cert":    clone(func(p *MachinePolicy) { p.SSH.PortalCert = true }),
	}
	for name, next := range high {
		if !HighRisk(&base, next) {
			t.Errorf("%s not counted as high-risk", name)
		}
	}
	if !HighRisk(nil, base) {
		t.Error("a genesis with SSH must count as high-risk")
	}
}

// softPasskey is a software ES256 passkey: its COSE key and an assertion over a payload (UP and UV).
type softPasskey struct {
	priv *ecdsa.PrivateKey
	pin  PinnedKey
	cose []byte
}

func newSoftPasskey(t *testing.T) softPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := priv.PublicKey.Bytes()
	// {1: 2, 3: -7, -1: 1, -2: x, -3: y} in canonical CBOR.
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:65]...)
	pin, err := NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	return softPasskey{priv: priv, pin: pin, cose: cose}
}

const softRPID, softOrigin = "portal.hsulab.net", "https://portal.hsulab.net"

func (p softPasskey) sign(t *testing.T, payload []byte) Signature {
	t.Helper()
	rp := sha256.Sum256([]byte(softRPID))
	authData := append(append([]byte{}, rp[:]...), 0x05, 0, 0, 0, 1)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": HashBase64URL(payload), "origin": softOrigin, "crossOrigin": false})
	cd := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cd[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return Signature{Type: KeyTypeWebAuthn, KeyID: p.pin.ID, Signature: EncodeBase64URL(sig), AuthenticatorData: EncodeBase64URL(authData), ClientDataJSON: EncodeBase64URL(clientData)}
}

// The sign-in roots a chain with an implicit passkey root (PROTOCOL.md 12.3.4); the first machine's enrollment
// bundle, signed by the same Passkey, completes it. Another key's bundle does not.
func TestImplicitRootCompletedByEnrollmentBundle(t *testing.T) {
	v := Verifier{RPID: softRPID, Origins: []string{softOrigin}}
	user := "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	passkey := newSoftPasskey(t)
	rootRaw, _ := jcs.Marshal(ChainRootDoc{Type: TypeChainRoot, UserID: user, CredentialID: EncodeBase64URL([]byte("cred")), PublicKey: EncodeBase64URL(passkey.cose)})
	implicit := Envelope{Payload: EncodeBase64URL(rootRaw), Signatures: []Signature{}}
	_, machine := testKey(t, 7)
	noise := make([]byte, 32)
	link := DeviceLink{Type: TypeDeviceLink, UserID: user, ChainSeq: 1, PrevHash: "", NewKey: machine.Ref("gpu1"), NoiseKey: EncodeBase64URL(noise), Label: "gpu1", Kind: KindMachine}
	pins := []SignerChain{{UserID: user, RootKeyID: passkey.pin.ID}}
	genesis := MachinePolicy{
		Type: TypeMachinePolicy, MachineID: "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10", MachineKeyID: machine.ID, NoiseKeyID: KeyIDFor(noise),
		OwnerUserID: user, Version: 1, Kind: "PERSONAL", Signers: pins,
		AdminsAllowed: AdminsAllowed{SSHAccounts: []string{}},
		SSH:           SSHPolicy{AccountMap: []AccountMap{}, SharedServer: SharedServer{Groups: []string{}}},
		Services:      []Service{}, Grants: []Grant{}, IssuedAt: NewTimestamp(time.Now()),
	}
	payload, err := NewApprovalPayload(genesis, link)
	if err != nil {
		t.Fatal(err)
	}
	bundle := NewEnvelope(payload, passkey.sign(t, payload))
	bundle.Chains = []ChainProof{{Links: []Envelope{implicit}}}
	if _, err := v.AcceptApproval(bundle, pins, nil, time.Now()); err != nil {
		t.Fatalf("the root's own Passkey could not enroll the first machine: %v", err)
	}
	// Stored as the chain's next entry, the bundle completes the root: the chain replays.
	stored := NewEnvelope(payload, bundle.Signatures[0])
	chain, err := VerifyChain(user, []Envelope{implicit, stored}, v)
	if err != nil || len(chain.Keys) != 1 || chain.Keys[0].ID != passkey.pin.ID || len(chain.Machines) != 1 {
		t.Fatalf("chain after the bundle: %+v %v", chain, err)
	}
	// Another Passkey cannot complete it.
	other := newSoftPasskey(t)
	forged := NewEnvelope(payload, other.sign(t, payload))
	forged.Chains = []ChainProof{{Links: []Envelope{implicit}}}
	if _, err := v.AcceptApproval(forged, pins, nil, time.Now()); CodeOf(err) != CodeSignerNotInPreviousSet {
		t.Fatalf("another passkey completed the root: %v", err)
	}
}
