package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
