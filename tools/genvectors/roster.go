package main

import (
	"fmt"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- administrator roster (hsulab.admin-roster/1) ----
//
// Users A and B are administrators in the genesis. User C is not one until version 2 adds it. Each user has a CLI
// root with a Passkey added by that root. The genesis is dated 2026-12-01, the changes 2026-12-05 and 2026-12-08,
// and the verifier's clock is 2026-12-09, except where a case says otherwise.

type rosterCase struct {
	Name            string            `json:"name"`
	Now             string            `json:"now"`
	Verifier        verifierJSON      `json:"verifier"`
	GenesisHash     string            `json:"genesisHash"`
	ChainRevoked    []revokedKeyJSON  `json:"chainRevoked,omitempty"`
	RosterRevokedAt map[string]uint64 `json:"rosterRevokedAt,omitempty"`
	Envelopes       []policy.Envelope `json:"envelopes"`
	Expect          rosterExpect      `json:"expect"`
}

// rosterExpect is the outcome of replaying every envelope of a case. Accepted cases name the final version, its
// payload hash and the administrators it lists.
type rosterExpect struct {
	Accept   bool                 `json:"accept,omitempty"`
	Reject   string               `json:"reject,omitempty"`
	Version  uint64               `json:"version,omitempty"`
	HeadHash string               `json:"headHash,omitempty"`
	Admins   []policy.SignerChain `json:"admins,omitempty"`
}

type rosterFile struct {
	Format string       `json:"format"`
	Suite  string       `json:"suite"`
	Cases  []rosterCase `json:"cases"`
}

func rosterVectors() rosterFile {
	rnow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	genesisAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	changeAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	laterAt := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	userC := "d4e5f6a7-1b2c-4d3e-8f90-a1b2c3d4e5f6"

	rootA := ed25519Key("roster root A")
	passA := es256Passkey("roster passkey A")
	chainA := newUserChain(userA, rootA, "roster root A")
	chainA.add(rootA, passA, "roster passkey A")

	rootB := ed25519Key("roster root B")
	passB := es256Passkey("roster passkey B")
	chainB := newUserChain(userB, rootB, "roster root B")
	chainB.add(rootB, passB, "roster passkey B")

	// The same root as chainB, then a different Passkey link at position 1: a fork of B's chain.
	forkB := newUserChain(userB, rootB, "roster root B")
	forkB.add(rootB, passB, "roster passkey B fork")

	rootC := ed25519Key("roster root C")
	passC := es256Passkey("roster passkey C")
	chainC := newUserChain(userC, rootC, "roster root C")
	chainC.add(rootC, passC, "roster passkey C")

	// Sorted by userId: userA < userB < userC.
	pinA, pinB, pinC := chainA.pin(), chainB.pin(), chainC.pin()
	browser := newSessionKey("roster browser")

	// signed is the payload signed by signer, with the signer's chain as the proof.
	signed := func(payload []byte, signer keyPair, links []policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		env.Chains = []policy.ChainProof{{Links: links}}
		return env
	}
	// sessionSigned is the payload signed by a browser session key delegated by passkey B at signIn.
	sessionSigned := func(payload []byte, signIn time.Time) policy.Envelope {
		d := browser.delegation(passB, signIn, 30*day)
		return policy.Envelope{
			Payload:    policy.EncodeBase64URL(payload),
			Signatures: []policy.Signature{browser.sign(payload)},
			Chains:     []policy.ChainProof{{Links: chainB.links, Delegation: &d}},
		}
	}
	doc := func(version uint64, prev string, at time.Time, admins []policy.SignerChain) []byte {
		return mustJSON(policy.AdminRoster{Type: policy.TypeAdminRoster, Version: version, PrevHash: prev, Admins: admins, IssuedAt: policy.NewTimestamp(at)})
	}

	adminsAB := []policy.SignerChain{pinA, pinB}
	adminsABC := []policy.SignerChain{pinA, pinB, pinC}
	g1 := doc(1, "", genesisAt, adminsAB)
	g1Hash := policy.HashBase64URL(g1)
	genesis := signed(g1, passA, chainA.links)

	v2 := doc(2, g1Hash, changeAt, adminsABC)
	v2Hash := policy.HashBase64URL(v2)
	v3 := doc(3, v2Hash, laterAt, []policy.SignerChain{pinA, pinC})
	v3Hash := policy.HashBase64URL(v3)

	nowString := rnow.Format("2006-01-02T15:04:05Z")
	rosterCaseOf := func(name, pinned string, envs []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCase{Name: name, Now: nowString, Verifier: verifier(), GenesisHash: pinned, Envelopes: envs, Expect: expect}
	}
	// selfPinned is a genesis case whose pin is the hash of the genesis itself, so only the structure can refuse it.
	selfPinned := func(name string, genesisPayload []byte, signer keyPair, links []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCaseOf(name, policy.HashBase64URL(genesisPayload), []policy.Envelope{signed(genesisPayload, signer, links)}, expect)
	}

	// Chain-position revocations (proofs): root B is revoked at chain length 2, the canonical head of chain B.
	chainRevokedB := []revokedKeyJSON{revokedAtLen(rootB.pin.ID, chainB.links, 2)}
	// Roster-version revocations (signing keys).
	passBRevokedAt2 := map[string]uint64{passB.pin.ID: 2}

	// A list of 65 administrators, sorted, each with a distinct userId and key ID.
	var many []policy.SignerChain
	for i := range 65 {
		many = append(many, policy.SignerChain{
			UserID:    fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			RootKeyID: policy.KeyIDFor(label(fmt.Sprintf("roster admin %d", i))),
		})
	}

	v2RemoveB := doc(2, g1Hash, changeAt, []policy.SignerChain{pinA})
	v3ByRemoved := doc(3, policy.HashBase64URL(v2RemoveB), laterAt, []policy.SignerChain{pinA})

	acceptedV1 := rosterExpect{Accept: true, Version: 1, HeadHash: g1Hash, Admins: adminsAB}
	acceptedV2 := rosterExpect{Accept: true, Version: 2, HeadHash: v2Hash, Admins: adminsABC}
	acceptedV3 := rosterExpect{Accept: true, Version: 3, HeadHash: v3Hash, Admins: []policy.SignerChain{pinA, pinC}}
	reject := func(code string) rosterExpect { return rosterExpect{Reject: code} }

	emptyGenesis := doc(1, "", genesisAt, []policy.SignerChain{})
	unsortedGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinB, pinA})
	duplicateGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinA, pinA})
	tooManyGenesis := doc(1, "", genesisAt, many)
	prevOnGenesis := doc(1, g1Hash, genesisAt, adminsAB)
	wrongPrev := doc(2, policy.HashBase64URL(label("not the head")), changeAt, adminsABC)
	earlyChange := doc(2, g1Hash, genesisAt.Add(-time.Hour), adminsABC)
	futureChange := doc(2, g1Hash, rnow.Add(time.Hour), adminsABC)
	gapChange := doc(3, g1Hash, laterAt, []policy.SignerChain{pinA, pinC})

	// Replayed 60 days after the changes: no clock check other than the issuedAt upper bound applies.
	later := rosterCaseOf("accepted: the same chain replayed 60 days later", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v3, passC, chainC.links)}, acceptedV3)
	later.Now = changeAt.Add(60 * day).Format("2006-01-02T15:04:05Z")

	revokedLater := rosterCaseOf("accepted: passkey B revoked at version 2 still stands for version 2", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, acceptedV2)
	revokedLater.RosterRevokedAt = passBRevokedAt2

	revokedThen := rosterCaseOf("rejected: passkey B revoked at version 2 signs version 3", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v3, passB, chainB.links)}, reject(policy.CodeSignerRevoked))
	revokedThen.RosterRevokedAt = passBRevokedAt2

	revokedAtZero := rosterCaseOf("rejected: passkey A revoked at version 0 signs the genesis", g1Hash,
		[]policy.Envelope{signed(g1, passA, chainA.links)}, reject(policy.CodeSignerRevoked))
	revokedAtZero.RosterRevokedAt = map[string]uint64{passA.pin.ID: 0}

	canonicalB := rosterCaseOf("accepted: a chain proof with root B revoked at its canonical head", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, acceptedV2)
	canonicalB.ChainRevoked = chainRevokedB

	forked := rosterCaseOf("rejected: a chain proof forked by a link of revoked root B", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, forkB.links)}, reject(policy.CodeRevokedSignerFork))
	forked.ChainRevoked = chainRevokedB

	return rosterFile{Format: formatName, Suite: "admin-roster", Cases: []rosterCase{
		rosterCaseOf("accepted: the genesis alone", g1Hash, []policy.Envelope{genesis}, acceptedV1),
		rosterCaseOf("accepted: the genesis, an administrator added, then another removed", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v3, passC, chainC.links)}, acceptedV3),
		later,
		revokedLater,
		revokedThen,
		revokedAtZero,
		canonicalB,
		forked,
		rosterCaseOf("rejected: a change signed by a session key, even within 10 minutes of its sign-in", g1Hash,
			[]policy.Envelope{genesis, sessionSigned(v2, changeAt.Add(-4*time.Minute))}, reject(policy.CodeRosterSignerWeak)),
		rosterCaseOf("rejected: a change signed by a device key", g1Hash,
			[]policy.Envelope{genesis, signed(v2, rootB, chainB.links[:1])}, reject(policy.CodeRosterSignerWeak)),
		selfPinned("rejected: the genesis signed by a device key", g1, rootA, chainA.links[:1], reject(policy.CodeRosterSignerWeak)),
		selfPinned("rejected: the genesis signed by a chain it does not list", g1, passC, chainC.links, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by a chain that is not an administrator", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passC, chainC.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by the administrator it removes", g1Hash,
			[]policy.Envelope{genesis, signed(v2RemoveB, passB, chainB.links), signed(v3ByRemoved, passB, chainB.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: the genesis is not the pinned hash", v2Hash, []policy.Envelope{genesis}, reject(policy.CodeRosterPinMismatch)),
		rosterCaseOf("rejected: version 3 directly after the genesis", g1Hash,
			[]policy.Envelope{genesis, signed(gapChange, passB, chainB.links)}, reject(policy.CodePolicyVersionGap)),
		rosterCaseOf("rejected: a change whose prevHash is not the previous version", g1Hash,
			[]policy.Envelope{genesis, signed(wrongPrev, passB, chainB.links)}, reject(policy.CodePolicyPrevHashMismatch)),
		rosterCaseOf("rejected: a version replayed after itself", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v2, passB, chainB.links)}, reject(policy.CodePolicyRollback)),
		rosterCaseOf("rejected: a change dated before the version it replaces", g1Hash,
			[]policy.Envelope{genesis, signed(earlyChange, passB, chainB.links)}, reject(policy.CodeIssuedBeforePrevious)),
		rosterCaseOf("rejected: a change dated beyond the clock skew", g1Hash,
			[]policy.Envelope{genesis, signed(futureChange, passB, chainB.links)}, reject(policy.CodeIssuedInFuture)),
		selfPinned("rejected: an empty administrator list", emptyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: administrators not sorted by userId", unsortedGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a duplicate administrator", duplicateGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: more than 64 administrators", tooManyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a genesis that has a prevHash", prevOnGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
	}}
}
