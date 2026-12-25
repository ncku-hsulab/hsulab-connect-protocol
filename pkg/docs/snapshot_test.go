package docs

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"maps"
	"net/netip"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

type viewSigner struct {
	key     policy.PinnedKey
	private ed25519.PrivateKey
}

func testViewSigner(t *testing.T, seed byte) viewSigner {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	key, err := policy.NewEd25519Key(private.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return viewSigner{key, private}
}

func (s viewSigner) sign(t *testing.T, doc any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(s.key, s.private, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.NewEnvelope(raw, sig).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyView(t *testing.T) {
	owner, admin := testViewSigner(t, 1), testViewSigner(t, 2)
	a, b := testViewSigner(t, 3).key, testViewSigner(t, 4).key
	trust := Trust{
		Machine: func(id string, genesis []byte, pin policy.PinnedKey) (identity.Authority, error) {
			if string(genesis) != "trusted-"+id || (id == "a" && pin.ID != a.ID) || (id == "b" && pin.ID != b.ID) {
				return identity.Authority{}, errors.New("untrusted enrollment")
			}
			return identity.Authority{Keys: []policy.PinnedKey{owner.key}}, nil
		},
		Admins: identity.Authority{Keys: []policy.PinnedKey{admin.key}},
	}
	local := Policy{Type: PolicyType, Machine: "a", Version: 1, Grants: []Grant{}, Enrollment: &Enrollment{
		KeyID: a.ID, Name: "desktop", Owner: "user", Kind: "PERSONAL", LeasedAddress: netip.MustParseAddr("10.77.1.1"),
	}}
	peer := Policy{Type: PolicyType, Machine: "b", Version: 1, Grants: []Grant{}, Enrollment: &Enrollment{
		KeyID: b.ID, Name: "gpu", Kind: "LAB",
	}}
	group := Group{Type: GroupType, GroupID: "g", Name: "lab", Version: 1, Members: []string{"a", "b"}, Signers: []string{admin.key.ID}}
	base := &controlv1.MeshView{
		Machines: []*controlv1.MeshMachine{
			{MachineId: "a", PublicKey: a.Public, GenesisPolicy: []byte("trusted-a"), Address: "10.77.8.1", Policies: [][]byte{owner.sign(t, local)}},
			{MachineId: "b", PublicKey: b.Public, GenesisPolicy: []byte("trusted-b"), Address: "10.77.9.2", Policies: [][]byte{owner.sign(t, peer)}},
		},
		Groups: []*controlv1.MeshGroup{{GroupId: "g", Documents: [][]byte{admin.sign(t, group)}}},
	}
	first, err := VerifyView(base, "a", trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Machines) != 2 || first.Machines["b"].Pin.ID != b.ID || len(first.Groups) != 1 || !first.Groups[0].Includes("g", "a", "b") {
		t.Fatal("missing signed enrollment or group membership")
	}
	// The server's lease decides, whatever address an old document still names.
	if first.Machines["a"].Address != netip.MustParseAddr("10.77.8.1") || first.Machines["b"].Address != netip.MustParseAddr("10.77.9.2") {
		t.Fatal("wrong leased address")
	}
	moved := proto.CloneOf(base)
	moved.Machines[1].Address = "10.77.200.7"
	if got, err := VerifyView(moved, "a", trust, first.Heads); err != nil || got.Machines["b"].Address != netip.MustParseAddr("10.77.200.7") || !maps.Equal(got.Heads, first.Heads) {
		t.Fatal("a moved lease must not need a new signature", err)
	}
	next := proto.CloneOf(base)
	peer.Version = 2
	peer.PrevHash = first.Heads["machine/b"].Hash
	peer.Enrollment.Name = "gpu-2"
	group.Version = 2
	group.PrevHash = first.Heads["group/g"].Hash
	group.Members = []string{"a"}
	next.Machines[1].Policies = append(next.Machines[1].Policies, owner.sign(t, peer))
	next.Groups[0].Documents = append(next.Groups[0].Documents, admin.sign(t, group))
	second, err := VerifyView(next, "a", trust, first.Heads)
	if err != nil {
		t.Fatal(err)
	}
	if second.Machines["b"].Policy.Enrollment().Name != "gpu-2" || second.Groups[0].Includes("g", "a", "b") {
		t.Fatal("successor did not replace previous state")
	}
	for _, id := range []string{"machine/b", "group/g"} {
		if first.Heads[id].Version != 1 || second.Heads[id].Version != 2 || second.Heads[id].Hash == first.Heads[id].Hash {
			t.Fatalf("wrong chain advancement for %s", id)
		}
	}
	reduced, err := VerifyView(&controlv1.MeshView{Machines: base.Machines[:1]}, "a", trust, second.Heads)
	if err != nil || len(reduced.Machines) != 1 || len(reduced.Groups) != 0 || !maps.Equal(reduced.Heads, second.Heads) {
		t.Fatal("omission must remove access but preserve heads", err)
	}
	if _, err := VerifyView(next, "a", trust, reduced.Heads); err != nil {
		t.Fatal("unchanged valid history must be accepted after omission", err)
	}

	reject := func(t *testing.T, v *controlv1.MeshView, previous map[string]Head) {
		t.Helper()
		before := maps.Clone(previous)
		got, err := VerifyView(v, "a", trust, previous)
		if err == nil || len(got.Heads)+len(got.Machines)+len(got.Groups) != 0 || !maps.Equal(before, previous) {
			t.Fatal("invalid directory accepted or partially applied")
		}
	}
	// Another machine whose own documents fail is left out alone, and its head does not move.
	refuse := func(t *testing.T, v *controlv1.MeshView, previous map[string]Head) {
		t.Helper()
		got, err := VerifyView(v, "a", trust, previous)
		if err != nil {
			t.Fatal("one machine stopped the others", err)
		}
		if _, in := got.Machines["b"]; in || got.Refused["b"] == nil || len(got.Machines) != 1 || got.Heads["machine/b"] != previous["machine/b"] {
			t.Fatal("invalid machine accepted or its head moved")
		}
	}
	alone := map[string]bool{}
	for _, name := range []string{
		"reserved address", "missing address", "mapped address", "foreign address", "untrusted genesis", "untrusted machine key",
		"empty policy chain", "noncanonical envelope", "wrong human signer", "bad predecessor",
		"signed key mismatch", "empty name", "missing personal owner",
	} {
		alone[name] = true
	}
	for name, mutate := range map[string]func(*controlv1.MeshView){
		"duplicate address":     func(v *controlv1.MeshView) { v.Machines[1].Address = v.Machines[0].Address },
		"reserved address":      func(v *controlv1.MeshView) { v.Machines[1].Address = "10.77.0.53" },
		"missing address":       func(v *controlv1.MeshView) { v.Machines[1].Address = "" },
		"mapped address":        func(v *controlv1.MeshView) { v.Machines[1].Address = "::ffff:10.77.9.2" },
		"foreign address":       func(v *controlv1.MeshView) { v.Machines[1].Address = "192.168.1.2" },
		"missing local":         func(v *controlv1.MeshView) { v.Machines = v.Machines[1:] },
		"untrusted genesis":     func(v *controlv1.MeshView) { v.Machines[1].GenesisPolicy = nil },
		"untrusted machine key": func(v *controlv1.MeshView) { v.Machines[1].PublicKey = admin.key.Public },
		"reused key":            func(v *controlv1.MeshView) { v.Machines[1].PublicKey = a.Public },
		"empty policy chain":    func(v *controlv1.MeshView) { v.Machines[1].Policies = nil },
		"nil machine":           func(v *controlv1.MeshView) { v.Machines = append(v.Machines, nil) },
		"empty group chain":     func(v *controlv1.MeshView) { v.Groups[0].Documents = nil },
		"noncanonical envelope": func(v *controlv1.MeshView) { v.Machines[1].Policies[0] = append(v.Machines[1].Policies[0], ' ') },
		"wrong human signer":    func(v *controlv1.MeshView) { v.Machines[1].Policies[1] = admin.sign(t, peer) },
		"duplicate group":       func(v *controlv1.MeshView) { v.Groups = append(v.Groups, v.Groups[0]) },
		"wrong group":           func(v *controlv1.MeshView) { v.Groups[0].GroupId = "other" },
		"untrusted admin": func(v *controlv1.MeshView) {
			g := group
			g.Signers = []string{owner.key.ID}
			v.Groups[0].Documents[1] = owner.sign(t, g)
		},
		"unlisted admin": func(v *controlv1.MeshView) {
			g := group
			g.Signers = []string{owner.key.ID}
			v.Groups[0].Documents[1] = admin.sign(t, g)
		},
		"invalid group members": func(v *controlv1.MeshView) {
			g := group
			g.Members = []string{"a", "a"}
			v.Groups[0].Documents[1] = admin.sign(t, g)
		},
		"bad predecessor": func(v *controlv1.MeshView) {
			p := peer
			p.PrevHash = group.PrevHash
			v.Machines[1].Policies[1] = owner.sign(t, p)
		},
	} {
		v := proto.CloneOf(next)
		mutate(v)
		t.Run(name, func(t *testing.T) {
			if alone[name] {
				refuse(t, v, first.Heads)
				return
			}
			reject(t, v, first.Heads)
		})
	}
	for name, mutate := range map[string]func(*Enrollment){
		"signed key mismatch":    func(e *Enrollment) { e.KeyID = a.ID },
		"empty name":             func(e *Enrollment) { e.Name = "" },
		"duplicate name":         func(e *Enrollment) { e.Name = local.Enrollment.Name },
		"missing personal owner": func(e *Enrollment) { e.Kind = "PERSONAL" },
	} {
		t.Run(name, func(t *testing.T) {
			p, e := peer, *peer.Enrollment
			mutate(&e)
			p.Enrollment = &e
			v := proto.CloneOf(next)
			v.Machines[1].Policies[1] = owner.sign(t, p)
			if alone[name] {
				refuse(t, v, first.Heads)
				return
			}
			reject(t, v, first.Heads)
		})
	}
	for _, kind := range []string{"machine", "group"} {
		t.Run(kind+" rollback", func(t *testing.T) {
			v := proto.CloneOf(next)
			if kind == "machine" {
				v.Machines[1].Policies = v.Machines[1].Policies[:1]
			} else {
				v.Groups[0].Documents = v.Groups[0].Documents[:1]
			}
			if kind == "machine" {
				refuse(t, v, reduced.Heads)
				return
			}
			reject(t, v, reduced.Heads)
		})
		t.Run(kind+" fork", func(t *testing.T) {
			v := proto.CloneOf(next)
			if kind == "machine" {
				p, e := peer, *peer.Enrollment
				e.Name = "fork"
				p.Enrollment = &e
				v.Machines[1].Policies[1] = owner.sign(t, p)
			} else {
				g := group
				g.Name = "fork"
				v.Groups[0].Documents[1] = admin.sign(t, g)
			}
			if kind == "machine" {
				refuse(t, v, reduced.Heads)
				return
			}
			reject(t, v, reduced.Heads)
		})
	}
}

func TestDurableSignature(t *testing.T) {
	s := testViewSigner(t, 9)
	a := identity.Authority{Keys: []policy.PinnedKey{s.key}}
	doc := Policy{Machine: "a", Type: PolicyType, Version: 1, Grants: []Grant{}}
	e, err := policy.DecodeEnvelope(s.sign(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	e.Chains = []policy.ChainProof{{Delegation: &policy.Envelope{}}}
	if _, err := VerifyPolicy(e, a, "a", Head{}); err == nil {
		t.Fatal("retained expiring delegation")
	}
	e.Chains = nil
	e.Signatures[0].Type = policy.KeyTypeP256
	if _, err := VerifyPolicy(e, a, "a", Head{}); err == nil {
		t.Fatal("accepted browser session")
	}
}

func TestVerifyViewMachineVersion(t *testing.T) {
	old, active := testViewSigner(t, 1), testViewSigner(t, 2)
	node := testViewSigner(t, 3).key
	p := Policy{Type: PolicyType, Machine: "lab", Version: 1, Grants: []Grant{}, Enrollment: &Enrollment{
		KeyID: node.ID, Name: "gpu", Kind: "LAB",
	}}
	first := old.sign(t, p)
	alsoActive := active.sign(t, p)
	raw, err := jcs.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	p.Version, p.PrevHash = 2, policy.HashBase64URL(raw)
	second := active.sign(t, p)
	m := &controlv1.MeshMachine{
		MachineId: "lab", Address: "10.77.9.3", PublicKey: node.Public, GenesisPolicy: []byte("trusted"),
		Policies: [][]byte{first, second}, Approvals: [][]byte{[]byte("old"), []byte("active")},
	}
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{m}}
	current := identity.Authority{Keys: []policy.PinnedKey{active.key}}
	trust := Trust{
		Machine: func(_ string, genesis []byte, _ policy.PinnedKey) (identity.Authority, error) {
			if string(genesis) != "trusted" {
				return identity.Authority{}, errSnapshot
			}
			return current, nil
		},
		MachineVersion: func(id string, e policy.Envelope, version uint64, approval []byte, a identity.Authority) (identity.Authority, error) {
			if id != "lab" || len(a.Keys) != 1 || a.Keys[0].ID != active.key.ID || len(e.Payload) == 0 {
				t.Fatal("incorrect authority or envelope")
			}
			switch {
			case version == 1 && string(approval) == "old":
				return identity.Authority{Keys: []policy.PinnedKey{old.key}}, nil
			case version == 2 && string(approval) == "active":
				return a, nil
			default:
				return identity.Authority{}, errSnapshot
			}
		},
	}
	previous := map[string]Head{"machine/lab": {Version: 1, Hash: p.PrevHash}}
	got, err := VerifyView(view, "lab", trust, previous)
	if err != nil || got.Heads["machine/lab"].Version != 2 {
		t.Fatal("could not rotate signer", err)
	}

	for name, change := range map[string]func(*controlv1.MeshMachine, *Trust){
		"genesis":          func(m *controlv1.MeshMachine, _ *Trust) { m.GenesisPolicy = nil },
		"missing approval": func(m *controlv1.MeshMachine, _ *Trust) { m.Approvals[1] = nil },
		"short list":       func(m *controlv1.MeshMachine, _ *Trust) { m.Approvals = m.Approvals[:1] },
		"long list":        func(m *controlv1.MeshMachine, _ *Trust) { m.Approvals = append(m.Approvals, nil) },
		"swapped approvals": func(m *controlv1.MeshMachine, _ *Trust) {
			m.Approvals[0], m.Approvals[1] = m.Approvals[1], m.Approvals[0]
		},
		"retired key": func(m *controlv1.MeshMachine, _ *Trust) { m.Policies[1] = old.sign(t, p) },
		"previous hash": func(m *controlv1.MeshMachine, _ *Trust) {
			fork := p
			fork.PrevHash = policy.HashBase64URL([]byte("fork"))
			m.Policies[1] = active.sign(t, fork)
		},
		"no verifier": func(m *controlv1.MeshMachine, tr *Trust) {
			tr.MachineVersion = nil
			m.Policies[0] = alsoActive
		},
		"omitted list": func(m *controlv1.MeshMachine, _ *Trust) {
			m.Approvals = nil
			m.Policies[0] = alsoActive
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, tr := proto.CloneOf(view), trust
			change(v.Machines[0], &tr)
			if _, err := VerifyView(v, "lab", tr, previous); err == nil {
				t.Fatal("accepted invalid approval history")
			}
		})
	}
}

// Older versions are checked as a hash chain only (PROTOCOL.md 12.35 rule 1). The newest version is correct in every case.
func TestVerifyViewPastVersions(t *testing.T) {
	owner, node := testViewSigner(t, 1), testViewSigner(t, 3).key
	trust := Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
		return identity.Authority{Keys: []policy.PinnedKey{owner.key}}, nil
	}}
	for name, tc := range map[string]struct {
		change func(*Policy)
		ok     bool
	}{
		"correct":       {func(*Policy) {}, true},
		"other type":    {func(p *Policy) { p.Type = "hsulab.machine-policy/1" }, false},
		"other machine": {func(p *Policy) { p.Machine = "gpu" }, false},
		"version gap":   {func(p *Policy) { p.Version = 5 }, false},
		"other hash":    {func(p *Policy) { p.PrevHash = policy.HashBase64URL([]byte("other")) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := &controlv1.MeshMachine{MachineId: "desk", Address: "10.77.9.3", PublicKey: node.Public}
			var head Head
			for i := range 3 {
				p := Policy{Type: PolicyType, Machine: "desk", Version: head.Version + 1, PrevHash: head.Hash, Grants: []Grant{}, Enrollment: &Enrollment{
					KeyID: node.ID, Name: "desk", Owner: "alice", Kind: "PERSONAL",
				}}
				if i == 1 {
					tc.change(&p)
				}
				raw, err := jcs.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				head = Head{p.Version, policy.HashBase64URL(raw)}
				m.Policies = append(m.Policies, owner.sign(t, p))
			}
			_, err := VerifyView(&controlv1.MeshView{Machines: []*controlv1.MeshMachine{m}}, "desk", trust, nil)
			if (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}

// A revoked key that signed earlier versions does not matter once another key has signed the newest one; a revoked
// newest signer stops that machine only.
func TestVerifyViewRevokedSigner(t *testing.T) {
	const user = "6f1e0c4a-2b3f-4a5e-8c6d-8e7f6a5b4c3d"
	root, laptop := testViewSigner(t, 1), testViewSigner(t, 2)
	noise := policy.EncodeBase64URL(make([]byte, 32))
	link := func(seq uint64, prev string, k viewSigner) (policy.Envelope, string) {
		doc := policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: user, ChainSeq: seq, PrevHash: prev, NewKey: k.key.Ref("key"), NoiseKey: noise, Label: "key"}
		env, err := policy.DecodeEnvelope(root.sign(t, doc))
		if err != nil {
			t.Fatal(err)
		}
		head, err := policy.LinkHeadHash(env)
		if err != nil {
			t.Fatal(err)
		}
		return env, head
	}
	l0, h0 := link(0, "", root)
	l1, h1 := link(1, h0, laptop)
	links := []policy.Envelope{l0, l1}
	// The documents are salted, so the signature covers the commitment to the rules.
	sign := func(by viewSigner, p Policy, raw []byte) []byte {
		c, err := CommitmentFor(p)
		if err != nil {
			t.Fatal(err)
		}
		env, err := policy.DecodeEnvelope(by.sign(t, c))
		if err != nil {
			t.Fatal(err)
		}
		env.Payload = policy.EncodeBase64URL(raw)
		env.Chains = []policy.ChainProof{{Links: links}}
		b, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	machine := func(id, ip string, seed byte, signers ...viewSigner) *controlv1.MeshMachine {
		node := testViewSigner(t, seed).key
		m := &controlv1.MeshMachine{MachineId: id, Address: ip, PublicKey: node.Public}
		prev := ""
		for i, by := range signers {
			p := Policy{Type: PolicyType, Machine: id, Version: uint64(i + 1), PrevHash: prev, Salt: noise, Grants: []Grant{}, Enrollment: &Enrollment{KeyID: node.ID, Name: id, Owner: user, Kind: "PERSONAL"}}
			raw, err := jcs.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			prev = policy.HashBase64URL(raw)
			m.Policies = append(m.Policies, sign(by, p, raw))
		}
		return m
	}
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{
		machine("desk", "10.77.8.1", 11, laptop, root),
		machine("gpu", "10.77.8.2", 12, root, laptop),
		machine("nas", "10.77.8.3", 13, laptop, laptop, root),
	}}
	verify := func(local string, revoked policy.Revocations) (Snapshot, error) {
		return VerifyView(view, local, Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
			return identity.Authority{Chains: []policy.SignerChain{{UserID: user, RootKeyID: root.key.ID}}, Revoked: revoked}, nil
		}}, nil)
	}
	if got, err := verify("desk", nil); err != nil || len(got.Machines) != 3 {
		t.Fatal("fixture", err)
	}
	revoked := policy.Revocations{user: {laptop.key.ID: {ChainSeq: 2, HeadHash: h1}}}
	got, err := verify("desk", revoked)
	if err != nil {
		t.Fatal("a revoked key in the history stopped every machine", err)
	}
	if len(got.Machines) != 2 || policy.CodeOf(got.Refused["gpu"]) != policy.CodeSignerRevoked || got.Machines["nas"].Policy.Head().Version != 3 {
		t.Fatal("only the machine whose newest rules the revoked key signed is left out", got.Refused)
	}
	if _, err := verify("gpu", revoked); policy.CodeOf(err) != policy.CodeSignerRevoked {
		t.Fatal("the local machine accepted rules by a revoked key", err)
	}
	other := policy.Revocations{"5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60": revoked.Of(user)}
	if got, err := verify("gpu", other); err != nil || len(got.Machines) != 3 {
		t.Fatal("another member's revocation of the same key counted", err)
	}
}
