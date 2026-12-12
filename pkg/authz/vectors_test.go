package authz_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestMeshVectors(t *testing.T) {
	var v struct {
		Machine                         string
		Now                             policy.Timestamp
		Human, Node                     policy.SignerRef
		Policy, Group, WrongSigner, Key policy.Envelope
	}
	raw, err := os.ReadFile("../../testdata/vectors/mesh.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	human, err := policy.PinnedKeyFromRef(v.Human)
	if err != nil {
		t.Fatal(err)
	}
	node, err := policy.PinnedKeyFromRef(v.Node)
	if err != nil {
		t.Fatal(err)
	}
	a := identity.Authority{Keys: []policy.PinnedKey{human}}
	p, err := docs.VerifyPolicy(v.Policy, a, v.Machine, docs.Head{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = docs.VerifyPolicy(v.WrongSigner, a, v.Machine, docs.Head{}); err == nil {
		t.Fatal("node authorized its own access")
	}
	g, err := docs.VerifyGroup(v.Group, a, "lab", docs.Head{})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.77.1.0")
	b, err := mesh.VerifyKey(v.Key, node, "source", ip, v.Now.Time)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := identity.Open[mesh.Key](v.Key, identity.Authority{Keys: []policy.PinnedKey{node}})
	if err != nil {
		t.Fatal(err)
	}
	wg, err := policy.DecodeBase64URL(key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	target := authz.NewTarget(p, "")
	target.Groups = []docs.VerifiedGroup{g}
	peer := authz.Peer{Binding: b, Kind: "machine"}
	q := authz.Packet{Source: ip, Key: [32]byte(wg), Protocol: "TCP", Port: 22, Account: "guest", ConnectCertificate: true}
	if !target.Authorize(peer, q, v.Now.Time) {
		t.Fatal("guest denied")
	}
	q.Account = "root"
	if target.Authorize(peer, q, v.Now.Time) {
		t.Fatal("root allowed")
	}
	q.Account = ""
	q.Protocol = "UDP"
	if target.Authorize(peer, q, v.Now.Time) {
		t.Fatal("UDP allowed")
	}
}
