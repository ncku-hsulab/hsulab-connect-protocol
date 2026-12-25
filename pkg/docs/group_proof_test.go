package docs

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestGroupProof(t *testing.T) {
	admin := testViewSigner(t, 11)
	trust := identity.Authority{Keys: []policy.PinnedKey{admin.key}}
	g := Group{
		Type: GroupType, GroupID: "group", Name: "private-name", Version: 1,
		Members: []string{"target", "private-c", "private-a", "source", "private-b"}, Signers: []string{admin.key.ID},
	}
	salts, err := NewGroupSalts(g)
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewGroupSalts(g)
	if err != nil || next.Name == salts.Name || next.Members["source"] == salts.Members["source"] {
		t.Fatal("expected fresh salts", err)
	}
	first, err := GroupCommitmentFor(g, salts)
	if err != nil {
		t.Fatal(err)
	}
	reordered := g
	reordered.Members = slices.Clone(g.Members)
	slices.Reverse(reordered.Members)
	if got, err := GroupCommitmentFor(reordered, salts); err != nil || got != first || g.Members[0] != "target" {
		t.Fatal("member order changed commitment or input", err)
	}
	env := signedDiscovery(t, admin, first)
	all, err := VerifyGroupCommitment(g, salts, env, trust, g.GroupID, Head{})
	if err != nil || !all.Includes(g.GroupID, "private-a", "source") {
		t.Fatal("valid full group refused", err)
	}
	g.Version, g.PrevHash = 2, all.Head().Hash
	c, err := GroupCommitmentFor(g, next)
	if err != nil || c.NameHash == first.NameHash || c.MembersRoot == first.MembersRoot {
		t.Fatal("salts did not blind both digests", err)
	}
	env = signedDiscovery(t, admin, c)
	full, err := VerifyGroupCommitment(g, next, env, trust, g.GroupID, all.Head())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyGroupCommitment(g, next, env, trust, g.GroupID, Head{}); err == nil {
		t.Fatal("accepted broken history")
	}
	hidden := signedDiscovery(t, admin, g)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{hidden}}}
	env.Signatures[0].ClientDataJSON = hidden.Payload
	p, err := ExtractPairProof(g, next, env, "source", "target")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jcs.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{g.Name, next.Name, "private-", next.Members["private-a"], next.Members["private-b"], next.Members["private-c"], hidden.Payload, "chains", "clientDataJSON"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("projected private group information")
		}
	}
	var received PairProof
	if err := json.Unmarshal(raw, &received); err != nil {
		t.Fatal(err)
	}
	pair, err := VerifyPairProof(received, trust, g.GroupID, "source", "target")
	if err != nil || pair.Head() != full.Head() || !pair.Includes(g.GroupID, "source", "target") || pair.Includes(g.GroupID, "private-a", "target") {
		t.Fatal("projection did not limit membership or preserve the head", err)
	}
	if len(p.Target.Path) != 1 || len(p.Source.Path) != 3 {
		t.Fatal("odd leaves must be promoted unchanged")
	}
	for _, ids := range [][2]string{{"target", "source"}, {"source", "missing"}, {"source", "source"}} {
		if _, err := VerifyPairProof(p, trust, g.GroupID, ids[0], ids[1]); err == nil {
			t.Fatal("accepted wrong endpoints")
		}
	}
	for _, ids := range [][2]string{{"source", "missing"}, {"target", "target"}} {
		if _, err := ExtractPairProof(g, next, env, ids[0], ids[1]); err == nil {
			t.Fatal("projected absent or identical endpoints")
		}
	}
	for _, mutate := range []func(*PairProof){
		func(q *PairProof) { q.Commitment.NameHash = first.NameHash },
		func(q *PairProof) { q.Commitment.MembersRoot = first.MembersRoot },
		func(q *PairProof) { q.Commitment.GroupID = "other" },
		func(q *PairProof) { q.Commitment.PrevHash = "" },
		func(q *PairProof) { q.Source.Salt = salts.Members["source"] },
		func(q *PairProof) { q.Source.Path[0].Left = !q.Source.Path[0].Left },
		func(q *PairProof) { q.Target.Path[0].Hash = first.MembersRoot },
		func(q *PairProof) { q.Source.Path = q.Source.Path[1:] },
		func(q *PairProof) { q.Signatures = nil },
		func(q *PairProof) { q.Signatures[0].Type = policy.KeyTypeP256 },
	} {
		var bad PairProof
		if err := json.Unmarshal(raw, &bad); err != nil {
			t.Fatal(err)
		}
		mutate(&bad)
		if _, err := VerifyPairProof(bad, trust, g.GroupID, "source", "target"); err == nil {
			t.Fatal("accepted altered proof")
		}
	}
	session := admin.key
	session.Session = &policy.SessionGrant{}
	for _, wrong := range []identity.Authority{
		{},
		{Keys: []policy.PinnedKey{testViewSigner(t, 12).key}},
		{Keys: []policy.PinnedKey{session}},
		{Keys: trust.Keys, Revoked: policy.Revocations{"user": {admin.key.ID: {}}}},
	} {
		if _, err := VerifyPairProof(p, wrong, g.GroupID, "source", "target"); err == nil {
			t.Fatal("accepted untrusted administrator")
		}
	}
	env.Chains[0].Delegation = &hidden
	if _, err := VerifyGroupCommitment(g, next, env, trust, g.GroupID, all.Head()); err == nil {
		t.Fatal("accepted delegated group")
	}
}

func TestGroupProofSalts(t *testing.T) {
	g := Group{Type: GroupType, GroupID: "g", Name: "name", Version: 1, Members: []string{}, Signers: []string{"admin"}}
	salt := func(b byte) string { return policy.EncodeBase64URL(bytes.Repeat([]byte{b}, 32)) }
	salts := GroupSalts{Name: salt(1), Members: map[string]string{}}
	c, err := GroupCommitmentFor(g, salts)
	if err != nil || c.MembersRoot != policy.HashBase64URL([]byte(`{"type":"hsulab.mesh-group-empty/1"}`)) {
		t.Fatal("invalid empty group", err)
	}
	g.Members = []string{"a", "b"}
	salts.Members["a"] = salt(2)
	for _, bad := range []string{"", salt(1), salt(2), salt(3) + "=", salt(3) + "\n", policy.EncodeBase64URL(make([]byte, 31))} {
		salts.Members["b"] = bad
		if _, err := GroupCommitmentFor(g, salts); err == nil {
			t.Fatal("invalid or reused salt accepted")
		}
	}
	salts.Members["b"] = salt(3)
	c, err = GroupCommitmentFor(g, salts)
	if err != nil {
		t.Fatal(err)
	}
	left := policy.HashBase64URL([]byte(`{"machineId":"a","salt":"` + salt(2) + `","type":"hsulab.mesh-group-member/1"}`))
	right := policy.HashBase64URL([]byte(`{"machineId":"b","salt":"` + salt(3) + `","type":"hsulab.mesh-group-member/1"}`))
	if c.MembersRoot != policy.HashBase64URL([]byte(`{"left":"`+left+`","right":"`+right+`","type":"hsulab.mesh-group-node/1"}`)) ||
		c.NameHash != policy.HashBase64URL([]byte(`{"name":"name","salt":"`+salt(1)+`","type":"hsulab.mesh-group-name/1"}`)) {
		t.Fatal("wrong JCS commitment domains")
	}
	g.Members[1] = "a"
	if _, err := NewGroupSalts(g); err == nil {
		t.Fatal("duplicate member accepted")
	}
}
