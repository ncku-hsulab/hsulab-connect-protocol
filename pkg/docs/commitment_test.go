package docs

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestCommitmentApproval(t *testing.T) {
	human, node := testViewSigner(t, 101), testViewSigner(t, 102)
	a := identity.Authority{Keys: []policy.PinnedKey{human.key}}
	grant := DefaultGrant("private-grant", Grantee{Type: "group", ID: "private-group"}, Ports{All: true}, time.Unix(1800000000, 0))
	grant.SSHAccounts = []string{"private-account"}
	p := Policy{
		Type: PolicyType, Machine: "node", Version: 1, Salt: policy.EncodeBase64URL(bytes.Repeat([]byte{0x2a}, 32)), Grants: []Grant{grant},
		Enrollment: &Enrollment{KeyID: node.key.ID, Kind: "PERSONAL", Name: "desktop", Owner: "alice", LeasedAddress: netip.MustParseAddr("10.77.1.15")},
	}
	canonical := func(doc any) []byte {
		t.Helper()
		raw, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	c, err := CommitmentFor(p)
	if err != nil {
		t.Fatal(err)
	}
	card := Card{Type: CardType, Machine: p.Machine, Enrollment: *p.Enrollment}
	hash := policy.HashBase64URL(canonical(p))
	if c.Type != "hsulab.mesh-commitment/1" || c.PolicyHash != hash || c.CardHash != policy.HashBase64URL(canonical(card)) {
		t.Fatal("commitment digest mismatch")
	}
	env := signedDiscovery(t, human, c)
	env.Payload = policy.EncodeBase64URL(canonical(p))
	v, err := VerifyPolicy(env, a, p.Machine, Head{})
	if err != nil || v.Head() != (Head{Version: 1, Hash: hash}) || v.Enrollment() != *p.Enrollment {
		t.Fatal("commitment rejected or wrong head", err)
	}

	// Old human-approved links may contain entire earlier policy documents.
	old := signedDiscovery(t, human, p)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{old}, Delegation: &old}}
	env.Signatures[0].ClientDataJSON = old.Payload
	proof, err := ExtractCardProof(env)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(canonical(proof))
	for _, private := range []string{"private-group", "private-grant", "private-account", p.Salt, env.Payload, "chains", "clientDataJSON"} {
		if strings.Contains(wire, private) {
			t.Fatal("private policy data in card proof")
		}
	}
	if got, e := VerifyCardProof(proof, a, p.Machine, node.key); e != nil || got != card {
		t.Fatal("projected card refused", e)
	}
	if _, e := VerifyPolicy(env, a, p.Machine, Head{}); e == nil {
		t.Fatal("delegation on durable policy accepted")
	}

	reject := func(q CardProof, trust identity.Authority) {
		t.Helper()
		if _, e := VerifyCardProof(q, trust, p.Machine, node.key); e == nil {
			t.Fatal("invalid card accepted")
		}
	}
	q := proof
	q.Card.Enrollment.Name = "forged"
	reject(q, a)
	q = proof
	q.PolicyHash = policy.HashBase64URL([]byte("substituted"))
	reject(q, a)
	q = proof
	q.Chains = env.Chains
	reject(q, a)
	reject(proof, identity.Authority{Keys: []policy.PinnedKey{node.key}})
	reject(proof, identity.Authority{Keys: a.Keys, Revoked: policy.Revocations{"user": {human.key.ID: {}}}})

	env.Chains = nil
	for _, salt := range []string{"", p.Salt + "=", p.Salt + "\n", policy.EncodeBase64URL(make([]byte, 31)), policy.EncodeBase64URL(make([]byte, 33))} {
		bad := p
		bad.Salt = salt
		if _, e := CommitmentFor(bad); e == nil {
			t.Fatal("invalid salt")
		}
	}
	if _, e := VerifyPolicy(old, a, p.Machine, Head{}); e == nil {
		t.Fatal("direct policy signature accepted with salt")
	}
	p.Grants = nil
	env.Payload = policy.EncodeBase64URL(canonical(p))
	if _, e := VerifyPolicy(env, a, p.Machine, Head{}); e == nil {
		t.Fatal("substituted policy accepted")
	}
	p.Grants = []Grant{}
	env.Payload = policy.EncodeBase64URL(canonical(p))
	if _, e := VerifyPolicy(env, a, p.Machine, Head{}); e == nil {
		t.Fatal("changed permissions accepted")
	}
	p.Salt = ""
	plain := signedDiscovery(t, human, p)
	if _, e := VerifyPolicy(plain, a, p.Machine, Head{}); e != nil {
		t.Fatal("unsalted fixture refused", e)
	}
	if _, e := ExtractCardProof(plain); e == nil {
		t.Fatal("unsalted policy projected")
	}
}
