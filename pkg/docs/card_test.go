package docs

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func signedDiscovery(t *testing.T, s viewSigner, doc any) policy.Envelope {
	t.Helper()
	env, err := policy.DecodeEnvelope(s.sign(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestCardEnrollment(t *testing.T) {
	human, node := testViewSigner(t, 64), testViewSigner(t, 65)
	owner := identity.Authority{Keys: []policy.PinnedKey{human.key}}
	b := Enrollment{KeyID: node.key.ID, Name: "gpu-1", Address: netip.MustParseAddr("10.77.1.2"), Kind: "PERSONAL", Owner: "alice"}
	card := Card{Type: CardType, Machine: "machine", Enrollment: b}
	env := signedDiscovery(t, human, card)
	if v, err := VerifyCard(env, owner, "machine", node.key); err != nil || v != card {
		t.Fatal("valid card refused", err)
	}
	for _, tc := range []struct {
		name    string
		doc     policy.Envelope
		machine string
		pin     policy.PinnedKey
	}{
		{"wrong machine", env, "other", node.key},
		{"wrong issuer", signedDiscovery(t, node, card), "machine", node.key},
		{"wrong pin", env, "machine", human.key},
		{"private fields", signedDiscovery(t, human, map[string]any{"type": CardType, "machine": "machine", "enrollment": b, "grants": []string{"private"}}), "machine", node.key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v, err := VerifyCard(tc.doc, owner, tc.machine, tc.pin); err == nil || v != (Card{}) {
				t.Fatal("unexpected card accepted")
			}
		})
	}
	for _, name := range []string{"", "-a", "a-", "a.b", "a\nb", "A", "a_b", strings.Repeat("z", 41)} {
		b.Name = name
		if ValidEnrollment(b) {
			t.Errorf("accepted name %q", name)
		}
	}
	for _, name := range []string{"a", "a-b", strings.Repeat("z", 40)} {
		b.Name = name
		if !ValidEnrollment(b) {
			t.Errorf("rejected name %q", name)
		}
	}
	b.Owner = ""
	if ValidEnrollment(b) {
		t.Fatal("missing personal owner")
	}
	b.Kind = "LAB"
	if !ValidEnrollment(b) {
		t.Fatal("valid lab card refused")
	}
	b.Address = netip.MustParseAddr("10.77.0.53")
	if ValidEnrollment(b) {
		t.Fatal("reserved address accepted")
	}
}

func TestInviteScope(t *testing.T) {
	node, other := testViewSigner(t, 70), testViewSigner(t, 71)
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0).UTC()
	key := mesh.Key{Type: mesh.KeyType, Node: "dest", IP: netip.MustParseAddr("10.77.2.4"), PublicKey: policy.EncodeBase64URL(sk.PublicKey().Bytes()), IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour))}
	binding, err := mesh.VerifyKey(signedDiscovery(t, node, key), node.key, key.Node, key.IP, now)
	if err != nil {
		t.Fatal(err)
	}
	d := Invite{Type: InviteType, Source: "src", Destination: "dest", GrantID: "grant", ExpiresAt: key.ExpiresAt}
	env := signedDiscovery(t, node, d)
	if got, err := VerifyInvite(env, node.key, binding, "src", "grant", now); err != nil || got != d {
		t.Fatal("valid hint refused", err)
	}
	invalid := func(doc Invite, s viewSigner, when time.Time) {
		t.Helper()
		if got, err := VerifyInvite(signedDiscovery(t, s, doc), node.key, binding, "src", "grant", when); err == nil || got != (Invite{}) {
			t.Fatal("unexpected invite accepted", doc)
		}
	}
	invalid(d, other, now)
	invalid(d, node, binding.Expires())
	for _, change := range []func(*Invite){
		func(i *Invite) { i.Source = "wrong" },
		func(i *Invite) { i.Destination = "wrong" },
		func(i *Invite) { i.GrantID = "wrong" },
		func(i *Invite) { i.Type = CardType },
		func(i *Invite) { i.ExpiresAt = policy.NewTimestamp(now) },
		func(i *Invite) { i.ExpiresAt = policy.NewTimestamp(binding.Expires().Add(time.Second)) },
	} {
		modified := d
		change(&modified)
		invalid(modified, node, now)
	}
}
