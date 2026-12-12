package main

import (
	"net/netip"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func meshVectors() map[string]any {
	person, node := ed25519Key("mesh human"), ed25519Key("mesh node")
	wrap := func(k keyPair, d any) policy.Envelope {
		b, err := jcs.Marshal(d)
		must(err)
		return policy.NewEnvelope(b, k.signEd(b))
	}
	g := docs.DefaultGrant(grantOne, docs.Grantee{Type: "group", ID: "lab"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}, issuedAt)
	g.SSHAccounts = []string{"guest"}
	p := docs.Policy{Type: docs.PolicyType, Machine: machineID, Version: 1, Grants: []docs.Grant{g}}
	group := docs.Group{Type: docs.GroupType, GroupID: "lab", Name: "Lab", Version: 1, Members: []string{"source", machineID}, Signers: []string{person.pin.ID}}
	key := mesh.Key{Type: mesh.KeyType, Node: "source", IP: netip.MustParseAddr("10.77.1.0"), PublicKey: policy.EncodeBase64URL(label("mesh public")), IssuedAt: policy.NewTimestamp(issuedAt), ExpiresAt: policy.NewTimestamp(issuedAt.Add(30 * 24 * time.Hour))}
	return map[string]any{"format": formatName, "suite": "mesh", "now": policy.NewTimestamp(now), "machine": machineID, "human": person.ref("human"), "node": node.ref("node"), "policy": wrap(person, p), "wrongSigner": wrap(node, p), "group": wrap(person, group), "key": wrap(node, key)}
}
