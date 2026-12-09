package main

import (
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- requester proof (PROTOCOL.md 12.8) ----

type requesterProofExpect struct {
	Accept bool   `json:"accept,omitempty"`
	Reject string `json:"reject,omitempty"`
	// On accept: the number of links and whether the terminal key and the delegation are present.
	Links      int  `json:"links,omitempty"`
	Terminal   bool `json:"terminal,omitempty"`
	Delegation bool `json:"delegation,omitempty"`
}

type requesterProofCase struct {
	Name string `json:"name"`
	// Proof is the exact JSON of the proof frame body (after the uint32 length).
	Proof  string               `json:"proof"`
	Expect requesterProofExpect `json:"expect"`
}

type requesterProofFile struct {
	Format string               `json:"format"`
	Suite  string               `json:"suite"`
	Cases  []requesterProofCase `json:"cases"`
}

func requesterProofVectors() requesterProofFile {
	// User A: CLI root, then Passkey P. The CLI device proves itself by the chain alone; the browser adds its
	// terminal key, signed by P or by a session key that P delegated.
	chainA := newUserChain(userA, ed25519Key("terminal A root"), "A root")
	passkey := es256Passkey("terminal passkey A")
	chainA.add(chainA.root, passkey, "iCloud 鑰匙圈")
	browser := newSessionKey("terminal browser A")
	byPasskeyPayload := terminalDoc(userA, now, 8*time.Hour)
	byPasskey := policy.NewEnvelope(byPasskeyPayload, passkey.sign(byPasskeyPayload))
	bySessionPayload := terminalDoc(userA, now, 8*time.Hour)
	bySession := policy.NewEnvelope(bySessionPayload, browser.sign(bySessionPayload))
	delegation := browser.delegation(passkey, now.Add(-5*time.Minute), 30*24*time.Hour)

	marshal := func(p policy.RequesterProof) string {
		data, err := policy.MarshalRequesterProof(p)
		must(err)
		return string(data)
	}
	device := marshal(policy.RequesterProof{Links: chainA.links})
	links := strings.TrimSuffix(strings.TrimPrefix(device, `{"links":`), `}`)
	terminal := strings.TrimSuffix(strings.TrimPrefix(marshal(policy.RequesterProof{Links: chainA.links, Terminal: &byPasskey}), device[:len(device)-1]+`,"terminal":`), `}`)
	accept := func(name, proof string, terminal, delegation bool) requesterProofCase {
		return requesterProofCase{Name: name, Proof: proof, Expect: requesterProofExpect{
			Accept: true, Links: len(chainA.links), Terminal: terminal, Delegation: delegation,
		}}
	}
	reject := func(name, proof string) requesterProofCase {
		return requesterProofCase{Name: name, Proof: proof, Expect: requesterProofExpect{Reject: policy.CodeRequesterProofInvalid}}
	}

	return requesterProofFile{Format: formatName, Suite: "requester-proof", Cases: []requesterProofCase{
		accept("accepted: device proof (CLI key), links only", device, false, false),
		accept("accepted: browser proof, terminal key signed by a Passkey",
			marshal(policy.RequesterProof{Links: chainA.links, Terminal: &byPasskey}), true, false),
		accept("accepted: browser proof, terminal key signed by a delegated session key",
			marshal(policy.RequesterProof{Links: chainA.links, Delegation: &delegation, Terminal: &bySession}), true, true),
		reject("rejected: the removed array form", links),
		reject("rejected: a version member", `{"version":1,"links":`+links+`}`),
		reject("rejected: an unknown member", `{"links":`+links+`,"extra":true}`),
		reject("rejected: no links", `{"terminal":`+terminal+`}`),
		reject("rejected: empty links", `{"links":[]}`),
		reject("rejected: null links", `{"links":null}`),
		reject("rejected: an explicit null terminal", `{"links":`+links+`,"terminal":null}`),
		reject("rejected: a delegation without a terminal key", `{"links":`+links+`,"delegation":`+terminal+`}`),
		reject("rejected: trailing data", device+` {}`),
	}}
}
