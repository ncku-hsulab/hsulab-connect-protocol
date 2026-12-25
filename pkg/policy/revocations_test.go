package policy

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

const (
	aliceID = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	bobID   = "6f1e0c4a-2b3f-4a5e-8c6d-8e7f6a5b4c3d"
)

// testChainOf returns the links of userID's chain, root then the other keys, each added by the root, and its head.
func testChainOf(t *testing.T, userID string, rootPriv ed25519.PrivateKey, root PinnedKey, others ...PinnedKey) ([]Envelope, string) {
	t.Helper()
	var links []Envelope
	head := ""
	for i, key := range append([]PinnedKey{root}, others...) {
		link := DeviceLink{
			Type: TypeDeviceLink, UserID: userID, ChainSeq: uint64(i), PrevHash: head,
			NewKey: key.Ref("key"), NoiseKey: EncodeBase64URL(make([]byte, 32)), Label: "key",
		}
		payload, err := jcs.Marshal(link)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignEd25519(root, rootPriv, payload)
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, NewEnvelope(payload, sig))
		head = HashBase64URL(payload)
	}
	return links, head
}

// One computer key is in the chains of two members, and both are pinned. Each member's revocation ends only what the
// key signs through that member's own chain.
func TestRevocationCountsForItsOwnMember(t *testing.T) {
	aliceRootPriv, aliceRoot := testKey(t, 1)
	bobRootPriv, bobRoot := testKey(t, 2)
	laptopPriv, laptop := testKey(t, 3)
	aliceLinks, aliceHead := testChainOf(t, aliceID, aliceRootPriv, aliceRoot, laptop)
	bobLinks, bobHead := testChainOf(t, bobID, bobRootPriv, bobRoot, laptop)
	alicePin, bobPin := SignerChain{UserID: aliceID, RootKeyID: aliceRoot.ID}, SignerChain{UserID: bobID, RootKeyID: bobRoot.ID}
	byAlice := Revocations{}.With(aliceID, laptop.ID, RevokedKey{ChainSeq: 2, HeadHash: aliceHead})
	byBoth := byAlice.With(bobID, laptop.ID, RevokedKey{ChainSeq: 2, HeadHash: bobHead})

	payload := []byte(`{"type":"test"}`)
	sig, err := SignEd25519(laptop, laptopPriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		pins    []SignerChain
		chains  [][]Envelope
		revoked Revocations
		code    string
	}{
		"no revocation":              {[]SignerChain{alicePin}, [][]Envelope{aliceLinks}, nil, ""},
		"revoked in the only chain":  {[]SignerChain{alicePin}, [][]Envelope{aliceLinks}, byAlice, CodeSignerRevoked},
		"revoked by another member":  {[]SignerChain{bobPin}, [][]Envelope{bobLinks}, byAlice, ""},
		"both pinned, one revoked":   {[]SignerChain{alicePin, bobPin}, [][]Envelope{aliceLinks, bobLinks}, byAlice, ""},
		"only the revoked one shown": {[]SignerChain{alicePin, bobPin}, [][]Envelope{aliceLinks}, byAlice, CodeSignerRevoked},
		"the live one is not pinned": {[]SignerChain{alicePin}, [][]Envelope{aliceLinks, bobLinks}, byAlice, CodeSignerRevoked},
		"both revoked":               {[]SignerChain{alicePin, bobPin}, [][]Envelope{aliceLinks, bobLinks}, byBoth, CodeSignerRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			env := NewEnvelope(payload, sig)
			for _, links := range c.chains {
				env.Chains = append(env.Chains, ChainProof{Links: links})
			}
			_, err := Verifier{}.VerifySigners(env, c.pins, c.revoked)
			if CodeOf(err) != c.code || (c.code == "") != (err == nil) {
				t.Fatalf("got %v, want code %q", err, c.code)
			}
		})
	}
}

// A chain is replayed with its own member's revocations only.
func TestReplayChainUsesItsOwnersRevocations(t *testing.T) {
	rootPriv, root := testKey(t, 1)
	_, laptop := testKey(t, 2)
	links, _ := testChainOf(t, aliceID, rootPriv, root, laptop)
	rootAt := RevokedKey{ChainSeq: 1, HeadHash: HashBase64URL([]byte("head"))}
	if _, _, err := (Verifier{}).ReplayChain(links, Revocations{}.With(aliceID, root.ID, rootAt)); CodeOf(err) != CodeSignerRevoked {
		t.Fatalf("own revocation: %v", err)
	}
	last, chain, err := Verifier{}.ReplayChain(links, Revocations{}.With(bobID, root.ID, rootAt))
	if err != nil || chain.UserID != aliceID || chain.Length != 2 || last.NewKey.KeyID != laptop.ID {
		t.Fatalf("another member's revocation stopped the chain: %v", err)
	}
	for _, bad := range [][]Envelope{nil, make([]Envelope, MaxChainLinks+1)} {
		if _, _, err := (Verifier{}).ReplayChain(bad, nil); CodeOf(err) != CodeDocumentInvalid {
			t.Fatalf("%d links: %v", len(bad), err)
		}
	}
}

// The machine's own key signs a local reset, unless the owner of a personal machine revoked it. A lab machine
// has no owner (PROTOCOL.md 12.35 rule 5).
func TestMachineKeyRevokedByItsOwnerOnly(t *testing.T) {
	const machineID = "11111111-2222-4333-8444-555555555555"
	_, root := testKey(t, 1)
	machinePriv, machine := testKey(t, 2)
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	doc := MachinePolicy{
		Type: TypeMachinePolicy, MachineID: machineID, MachineKeyID: machine.ID, NoiseKeyID: KeyIDFor(make([]byte, 32)),
		OwnerUserID: aliceID, Version: 2, PrevHash: HashBase64URL([]byte("v1")), Kind: "PERSONAL",
		Signers:       []SignerChain{{UserID: aliceID, RootKeyID: root.ID}},
		AdminsAllowed: AdminsAllowed{SSHAccounts: []string{}},
		SSH:           SSHPolicy{AccountMap: []AccountMap{}, SharedServer: SharedServer{Groups: []string{}}},
		Services:      []Service{}, Grants: []Grant{}, IssuedAt: NewTimestamp(at),
	}
	accept := func(from, to, revokedBy string) error {
		t.Helper()
		next := doc
		next.Kind = to
		if from != to {
			next.AuthorityChange = &AuthorityChange{To: authorityOf(to, aliceID)}
		}
		payload, err := jcs.Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignEd25519(machine, machinePriv, payload)
		if err != nil {
			t.Fatal(err)
		}
		state := NewMachineState(machineID, machine.ID, doc.Signers)
		state.OwnerUserID, state.Kind, state.Version, state.HeadHash = aliceID, from, 1, doc.PrevHash
		if state, err = state.WithMachineKey(machine.Public); err != nil {
			t.Fatal(err)
		}
		state = state.WithDeviceKeyRevocation(revokedBy, machine.ID, RevokedKey{ChainSeq: 2, HeadHash: doc.PrevHash})
		_, _, err = state.AcceptPolicy(NewEnvelope(payload, sig), Verifier{}, at)
		return err
	}
	if err := accept("PERSONAL", "PERSONAL", bobID); err != nil {
		t.Fatalf("another member revoked the machine key: %v", err)
	}
	if err := accept("PERSONAL", "PERSONAL", aliceID); CodeOf(err) != CodeSignerRevoked {
		t.Fatalf("the owner revoked the machine key: %v", err)
	}
	if err := accept("PERSONAL", "LAB", aliceID); CodeOf(err) != CodeSignerRevoked {
		t.Fatalf("a revoked machine key made its machine a lab machine: %v", err)
	}
	if err := accept("LAB", "LAB", aliceID); err != nil {
		t.Fatalf("the enroller's revocation stopped a lab machine: %v", err)
	}
}

func TestRevocationsWithCopies(t *testing.T) {
	var none Revocations
	one := none.With(aliceID, "a", RevokedKey{ChainSeq: 1})
	two := one.With(aliceID, "b", RevokedKey{ChainSeq: 2})
	if none.Has(aliceID, "a") || one.Has(aliceID, "b") || !two.Has(aliceID, "a") || !two.Has(aliceID, "b") || two.Has(bobID, "a") {
		t.Fatalf("none %v, one %v, two %v", none, one, two)
	}
}
