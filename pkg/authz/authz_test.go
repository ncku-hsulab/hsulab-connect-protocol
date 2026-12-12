// Package authz_test exercises signed documents through the public interfaces.
package authz_test

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

var now = time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

func signer(t *testing.T, seed byte) (policy.PinnedKey, func(any) policy.Envelope) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(append([]byte{seed}, make([]byte, 31)...))
	key, err := policy.NewEd25519Key(private.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return key, func(doc any) policy.Envelope {
		raw, e := jcs.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		sig, e := policy.SignEd25519(key, private, raw)
		if e != nil {
			t.Fatal(e)
		}
		return policy.NewEnvelope(raw, sig)
	}
}

func TestTarget(t *testing.T) {
	human, sign := signer(t, 1)
	node, signNode := signer(t, 2)
	trust := identity.Authority{Keys: []policy.PinnedKey{human}}
	ip := netip.MustParseAddr("10.77.1.0")
	wg := [32]byte{9}
	k := mesh.Key{Type: mesh.KeyType, Node: "a", IP: ip, PublicKey: policy.EncodeBase64URL(wg[:]), IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(30 * 24 * time.Hour))}
	binding, err := mesh.VerifyKey(signNode(k), node, "a", ip, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mesh.VerifyKey(sign(k), node, "a", ip, now); err == nil {
		t.Fatal("wrong signer")
	}
	g := docs.Grant{ID: "g", Grantee: docs.Grantee{Type: "owner-machines"}, Ports: docs.Ports{All: true}, StartsAt: policy.NewTimestamp(now)}
	p := docs.Policy{Type: docs.PolicyType, Machine: "b", Version: 1, Grants: []docs.Grant{g}}
	verify := func() docs.VerifiedPolicy {
		v, e := docs.VerifyPolicy(sign(p), trust, "b", docs.Head{})
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	if _, err = docs.VerifyPolicy(signNode(p), trust, "b", docs.Head{}); err == nil {
		t.Fatal("node signed policy")
	}
	first := verify()
	q := authz.Packet{Source: ip, Key: wg, Protocol: "TCP", Port: 22}
	peer := authz.Peer{Binding: binding, Kind: "machine", Owner: "u"}
	target := authz.NewTarget(first, "u")
	second := g
	second.ID = "second"
	p.Grants = []docs.Grant{g, second}
	multi := authz.NewTarget(verify(), "u")
	p.Grants = []docs.Grant{g}
	if !multi.AllowsDialGrant(peer, "a", "second", now) || multi.AllowsDialGrant(peer, "a", "", now) {
		t.Fatal("invitation depended on grant order")
	}
	multi.Revoked = map[string]bool{"second": true}
	if multi.AllowsDialGrant(peer, "a", "second", now) || !multi.AllowsDialGrant(peer, "a", "g", now) {
		t.Fatal("another grant bypassed an invitation revocation")
	}
	check := func(want bool) {
		t.Helper()
		if got := target.Authorize(peer, q, now); got != want {
			t.Fatalf("Authorize = %v, want %v", got, want)
		}
	}
	check(true)
	q.Account = "root"
	check(false)
	q.Account = ""
	q.Protocol = "ICMP_ECHO"
	q.Port = 0
	check(true)
	q.Protocol = "ICMP_REDIRECT"
	check(false)
	q.Protocol = "UDP"
	q.Port = 123
	check(true)
	q.Source = ip.Next()
	check(false)
	q.Source = ip
	q.Key[0]++
	check(false)
	q.Key = wg
	peer.Revoked = true
	check(false)
	peer.Revoked = false
	peer.Kind = "shared"
	check(false)
	peer.Kind = "machine"
	peer.Owner = "other"
	check(false)
	peer.Owner = "u"
	if target.Authorize(peer, q, now.Add(30*24*time.Hour)) {
		t.Fatal("expired binding")
	}
	view := docs.DefaultGrant("view", docs.Grantee{Type: "user", ID: "u", ChainRootKeyID: "root"}, docs.Ports{Ranges: []docs.Range{}}, now)
	view.DeviceKey = "device"
	p.Grants[0] = view
	target = authz.NewTarget(verify(), "u")
	peer.User = "u"
	peer.ChainRootKeyID = "root"
	peer.DeviceKey = "device"
	if !target.CanView(peer, now) || target.Visible(peer, now) {
		t.Fatal("status only")
	}
	check(false)
	peer.Kind = "shared"
	if target.CanView(peer, now) {
		t.Fatal("personal view on shared host")
	}
	peer.Kind = "machine"
	peer.DeviceKey = "other"
	if target.CanView(peer, now) {
		t.Fatal("device binding lost")
	}
	p.Grants[0] = g
	p.Version = 2
	if _, err = docs.VerifyPolicy(sign(p), trust, "b", first.Head()); err == nil {
		t.Fatal("missing predecessor")
	}
	p.PrevHash = first.Head().Hash
	if _, err = docs.VerifyPolicy(sign(p), trust, "b", first.Head()); err != nil {
		t.Fatal(err)
	}
	p.Version = 1
	p.PrevHash = ""
	g.Grantee = docs.Grantee{Type: "group", ID: "lab"}
	g.IdleExpiry = 1
	g.Ports = docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}
	g.SSHAccounts = []string{"guest"}
	p.Grants[0] = g
	target = authz.NewTarget(verify(), "u")
	q.Protocol = "TCP"
	q.Port = 22
	q.Account = "guest"
	q.ConnectCertificate = true
	check(false)
	group := docs.Group{Type: docs.GroupType, GroupID: "lab", Version: 1, Name: "Lab", Members: []string{"a", "b"}, Signers: []string{human.ID}}
	verified, e := docs.VerifyGroup(sign(group), trust, "lab", docs.Head{})
	if e != nil {
		t.Fatal(e)
	}
	target.Groups = []docs.VerifiedGroup{verified}
	peer.Kind = "shared"
	check(true)
	q.ConnectCertificate = false
	check(false)
	q.ConnectCertificate = true
	q.Account = "root"
	check(false)
	q.Account = ""
	q.Protocol = "UDP"
	check(false)
	q.Protocol = "TCP"
	q.Port = 23
	check(false)
	q.Port = 22
	if target.Authorize(peer, q, now.Add(24*time.Hour)) || target.Visible(peer, now.Add(24*time.Hour)) {
		t.Fatal("expired grant")
	}
	if !target.Visible(peer, now) {
		t.Fatal("missing DNS visibility")
	}
}

func TestChallenge(t *testing.T) {
	node, sign := signer(t, 3)
	_, other := signer(t, 4)
	c := mesh.NewChallenge("a", "b", netip.MustParseAddrPort("10.70.1.2:9000"), now.Add(time.Second))
	p := c.Request()
	wrong := p
	wrong.To = "c"
	if c.Accept(sign(wrong), node, now) || c.Accept(other(p), node, now) || c.Accept(policy.Envelope{}, node, now) {
		t.Fatal("untrusted path")
	}
	if !c.Accept(sign(p), node, now) || c.Accept(sign(p), node, now) {
		t.Fatal("challenge not single use")
	}
}

func TestPools(t *testing.T) {
	for _, s := range []string{"10.77.0.1", "10.77.0.53", "10.77.0.255", "10.77.255.255", "10.78.1.1", "::ffff:10.77.1.1", "fd68:7375:6c62::1", "fd68:7375:6c61::1", "fd68:7375:6c61::ffff"} {
		if mesh.NodeIP(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"10.77.1.0", "10.77.255.254", "fd68:7375:6c61::100"} {
		if !mesh.NodeIP(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
}
