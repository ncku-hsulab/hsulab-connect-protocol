package main

import (
	"fmt"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- administrator roster and key revocations (hsulab.admin-roster/1, hsulab.key-revocation/1) ----
//
// Users A and B are administrators in the genesis. User C is not one until version 2 adds it. Each user has a CLI
// root with a Passkey added by that root. User A also has a laptop device key, added at chain position 2. The genesis
// is dated 2026-12-01 and the changes 2026-12-05 and 2026-12-08. Replay reads no clock, so a case has no verifier time.

type rosterCase struct {
	Name          string                    `json:"name"`
	Verifier      verifierJSON              `json:"verifier"`
	GenesisHash   string                    `json:"genesisHash"`
	Envelopes     []policy.Envelope         `json:"envelopes"`
	Revocations   []policy.Envelope         `json:"revocations,omitempty"`
	LegacyRevoked []policy.LegacyRevocation `json:"legacyRevoked,omitempty"`
	Expect        rosterExpect              `json:"expect"`
}

// rosterExpect is the outcome of a case. Accepted cases name the final version, its payload hash, its administrators,
// the resolved roster positions and the revocation documents that did not verify (by their index).
type rosterExpect struct {
	Accept    bool                 `json:"accept,omitempty"`
	Reject    string               `json:"reject,omitempty"`
	Version   uint64               `json:"version,omitempty"`
	HeadHash  string               `json:"headHash,omitempty"`
	Admins    []policy.SignerChain `json:"admins,omitempty"`
	RevokedAt map[string]uint64    `json:"revokedAt,omitempty"`
	Rejected  []rejectedJSON       `json:"rejected,omitempty"`
}

type rejectedJSON struct {
	Index int    `json:"index"`
	Code  string `json:"code"`
}

// revocationCase checks one revocation document on its own, against the genesis state (roster version 1).
type revocationCase struct {
	Name     string          `json:"name"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   rosterExpect    `json:"expect"`
}

type rosterGenesis struct {
	Hash     string          `json:"hash"`
	Envelope policy.Envelope `json:"envelope"`
}

type rosterFile struct {
	Format      string           `json:"format"`
	Suite       string           `json:"suite"`
	Genesis     rosterGenesis    `json:"genesis"`
	Cases       []rosterCase     `json:"cases"`
	Revocations []revocationCase `json:"revocations"`
}

func rosterVectors() rosterFile {
	rnow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	genesisAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	changeAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	laterAt := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	rev1At := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	sessAt := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	userC := "d4e5f6a7-1b2c-4d3e-8f90-a1b2c3d4e5f6"

	rootA := ed25519Key("roster root A")
	passA := es256Passkey("roster passkey A")
	chainA := newUserChain(userA, rootA, "roster root A")
	chainA.add(rootA, passA, "roster passkey A")
	laptopA := ed25519Key("roster laptop A")
	chainA.add(rootA, laptopA, "roster laptop A")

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

	// signed is the payload signed by signer, with one chain proof.
	signed := func(payload []byte, signer keyPair, links []policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		env.Chains = []policy.ChainProof{{Links: links}}
		return env
	}
	// multi is signed with one chain proof per list in proofs.
	multi := func(payload []byte, signer keyPair, proofs ...[]policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		for _, links := range proofs {
			env.Chains = append(env.Chains, policy.ChainProof{Links: links})
		}
		return env
	}
	// sessionSigned is the payload signed by the browser session key, delegated by passkey at signIn. The proof is
	// the chain of the passkey.
	sessionSigned := func(payload []byte, signIn time.Time, passkey keyPair, links []policy.Envelope) policy.Envelope {
		d := browser.delegation(passkey, signIn, 30*day)
		return policy.Envelope{
			Payload:    policy.EncodeBase64URL(payload),
			Signatures: []policy.Signature{browser.sign(payload)},
			Chains:     []policy.ChainProof{{Links: links, Delegation: &d}},
		}
	}
	doc := func(version uint64, prev string, at time.Time, admins []policy.SignerChain) []byte {
		return mustJSON(policy.AdminRoster{Type: policy.TypeAdminRoster, Version: version, PrevHash: prev, Admins: admins, IssuedAt: policy.NewTimestamp(at)})
	}
	revDoc := func(userID, keyID string, seq uint64, head string, roster uint64, at time.Time) []byte {
		return mustJSON(policy.KeyRevocation{
			Type: policy.TypeKeyRevocation, UserID: userID, KeyID: keyID,
			RevokedAtChainSeq: seq, RevokedAtHeadHash: head, RosterVersion: roster, IssuedAt: policy.NewTimestamp(at),
		})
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
	// The same change dated a year after the others. The replay has no clock, so it is accepted.
	v2Far := doc(2, g1Hash, rnow.AddDate(1, 0, 0), adminsABC)
	v2FarHash := policy.HashBase64URL(v2Far)

	rosterCaseOf := func(name, pinned string, envs []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCase{Name: name, Verifier: verifier(), GenesisHash: pinned, Envelopes: envs, Expect: expect}
	}
	// selfPinned is a genesis case whose pin is the hash of the genesis itself, so only the structure can refuse it.
	selfPinned := func(name string, genesisPayload []byte, signer keyPair, links []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCaseOf(name, policy.HashBase64URL(genesisPayload), []policy.Envelope{signed(genesisPayload, signer, links)}, expect)
	}

	// The position of passkey A and laptop A: chain length 3, the canonical head of chain A there.
	headA3 := headOf(chainA.links[:3])
	headB2 := headOf(chainB.links[:2])
	headC2 := headOf(chainC.links[:2])
	forgedHead := policy.HashBase64URL(label("forged head"))

	revSelfPassA := signed(revDoc(userA, passA.pin.ID, 3, headA3, 1, rev1At), laptopA, chainA.links)
	revAdminPassA := multi(revDoc(userA, passA.pin.ID, 3, headA3, 1, rev1At.Add(time.Hour)), passB, chainB.links, chainA.links)
	revForged := signed(revDoc(userA, passA.pin.ID, 3, forgedHead, 1, rev1At), laptopA, chainA.links)
	revBySelf := signed(revDoc(userA, passA.pin.ID, 3, headA3, 1, rev1At), passA, chainA.links)
	revOutsider := multi(revDoc(userA, passA.pin.ID, 3, headA3, 1, rev1At), passC, chainC.links, chainA.links)
	revLate := multi(revDoc(userA, passA.pin.ID, 3, headA3, 2, rev1At.Add(2*time.Hour)), passB, chainB.links, chainA.links)
	revRootB := signed(revDoc(userB, rootB.pin.ID, 2, headB2, 1, rev1At), passB, chainB.links)
	revSessionL := sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, sessAt), sessAt.Add(-time.Hour), passA, chainA.links)
	revSessionExpired := sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, sessAt), sessAt.Add(-31*day), passA, chainA.links)
	revNotForRoster := multi(revDoc(userA, passA.pin.ID, 3, headA3, 5, rev1At), passB, chainB.links, chainA.links)
	legacyPassC := policy.Legacy(passC.pin.ID, 2, headC2)
	legacyPassA := policy.Legacy(passA.pin.ID, 3, headA3)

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
	// Version 2 signed by the browser session key of passkey B.
	v2Session := sessionSigned(v2, changeAt.Add(-4*time.Minute), passB, chainB.links)

	acceptedV1 := rosterExpect{Accept: true, Version: 1, HeadHash: g1Hash, Admins: adminsAB}
	acceptedV2 := rosterExpect{Accept: true, Version: 2, HeadHash: v2Hash, Admins: adminsABC}
	acceptedV3 := rosterExpect{Accept: true, Version: 3, HeadHash: v3Hash, Admins: []policy.SignerChain{pinA, pinC}}
	reject := func(code string) rosterExpect { return rosterExpect{Reject: code} }

	emptyGenesis := doc(1, "", genesisAt, []policy.SignerChain{})
	unsortedGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinB, pinA})
	duplicateGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinA, pinA})
	tooManyGenesis := doc(1, "", genesisAt, many)
	prevOnGenesis := doc(1, g1Hash, genesisAt, adminsAB)
	earlyChange := doc(2, g1Hash, genesisAt.Add(-time.Hour), adminsABC)
	gapChange := doc(3, g1Hash, laterAt, []policy.SignerChain{pinA, pinC})

	withRevocations := func(c rosterCase, docs ...policy.Envelope) rosterCase {
		c.Revocations = docs
		return c
	}
	withLegacy := func(c rosterCase, legacy ...policy.LegacyRevocation) rosterCase {
		c.LegacyRevoked = legacy
		return c
	}
	expectWith := func(e rosterExpect, revokedAt map[string]uint64, rejected ...rejectedJSON) rosterExpect {
		e.RevokedAt = revokedAt
		e.Rejected = rejected
		return e
	}

	forkedV2 := rosterCaseOf("rejected: a proof forked by a link of the revoked root", g1Hash,
		[]policy.Envelope{genesis, signed(v2, passB, forkB.links)}, reject(policy.CodeRevokedSignerFork))
	forkedV2 = withRevocations(forkedV2, revRootB)

	passABy1 := map[string]uint64{passA.pin.ID: 1}

	cases := []rosterCase{
		rosterCaseOf("accepted: the genesis alone", g1Hash, []policy.Envelope{genesis}, acceptedV1),
		rosterCaseOf("accepted: the genesis, an administrator added, then another removed", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v3, passC, chainC.links)}, acceptedV3),
		rosterCaseOf("accepted: a version dated a year after the others is not refused on replay", g1Hash,
			[]policy.Envelope{genesis, signed(v2Far, passB, chainB.links)},
			rosterExpect{Accept: true, Version: 2, HeadHash: v2FarHash, Admins: adminsABC}),
		withRevocations(rosterCaseOf("accepted: a passkey revoked at version 1 still signed the genesis", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, passABy1)), revSelfPassA),
		withRevocations(rosterCaseOf("rejected: a passkey revoked at version 1 signs version 2", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passA, chainA.links)}, reject(policy.CodeSignerRevoked)), revSelfPassA),
		withRevocations(rosterCaseOf("accepted: an administrator's Passkey revokes another user's key at version 1", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, expectWith(acceptedV2, passABy1)), revAdminPassA),
		withRevocations(rosterCaseOf("accepted: a forged position is not counted and the roster still verifies", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{}, rejectedJSON{Index: 0, Code: policy.CodeRevocationPosition})), revForged),
		withRevocations(rosterCaseOf("accepted: a key cannot revoke itself and the roster still verifies", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{}, rejectedJSON{Index: 0, Code: policy.CodeRevocationInvalid})), revBySelf),
		withRevocations(rosterCaseOf("accepted: a revocation by a chain that is not an administrator is not counted", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{}, rejectedJSON{Index: 0, Code: policy.CodeSignerNotInPreviousSet})), revOutsider),
		withRevocations(rosterCaseOf("accepted: the lower roster position wins, in either order", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, expectWith(acceptedV2, passABy1)), revLate, revSelfPassA),
		withRevocations(rosterCaseOf("accepted: a session key of the chain revokes a device key at version 1", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{laptopA.pin.ID: 1})), revSessionL),
		withRevocations(rosterCaseOf("accepted: a session key whose delegation had expired is not counted", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{}, rejectedJSON{Index: 0, Code: policy.CodeSessionKeyExpired})), revSessionExpired),
		withRevocations(rosterCaseOf("accepted: a chain root revoked at its canonical head still replays", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, expectWith(acceptedV2, map[string]uint64{rootB.pin.ID: 1})), revRootB),
		forkedV2,
		withLegacy(rosterCaseOf("accepted: a legacy unsigned revocation counts as roster version 0", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links)}, expectWith(acceptedV2, map[string]uint64{passC.pin.ID: 0})), legacyPassC),
		withLegacy(rosterCaseOf("rejected: a legacy revocation at version 0 refuses the genesis signed by that key", g1Hash,
			[]policy.Envelope{genesis}, reject(policy.CodeSignerRevoked)), legacyPassA),
		withRevocations(rosterCaseOf("accepted: a revocation for a roster version not in the chain is not counted", g1Hash,
			[]policy.Envelope{genesis}, expectWith(acceptedV1, map[string]uint64{}, rejectedJSON{Index: 0, Code: policy.CodeRevocationInvalid})), revNotForRoster),
		rosterCaseOf("rejected: the genesis is not the pinned hash", v2Hash, []policy.Envelope{genesis}, reject(policy.CodeRosterPinMismatch)),
		rosterCaseOf("rejected: version 3 directly after the genesis", g1Hash,
			[]policy.Envelope{genesis, signed(gapChange, passB, chainB.links)}, reject(policy.CodePolicyVersionGap)),
		rosterCaseOf("rejected: a change whose prevHash is not the previous version", g1Hash,
			[]policy.Envelope{genesis, signed(doc(2, policy.HashBase64URL(label("not the head")), changeAt, adminsABC), passB, chainB.links)}, reject(policy.CodePolicyPrevHashMismatch)),
		rosterCaseOf("rejected: a version replayed after itself", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passB, chainB.links), signed(v2, passB, chainB.links)}, reject(policy.CodePolicyRollback)),
		rosterCaseOf("rejected: a change dated before the version it replaces", g1Hash,
			[]policy.Envelope{genesis, signed(earlyChange, passB, chainB.links)}, reject(policy.CodeIssuedBeforePrevious)),
		rosterCaseOf("rejected: a change signed by a session key", g1Hash,
			[]policy.Envelope{genesis, v2Session}, reject(policy.CodeRosterSignerWeak)),
		rosterCaseOf("rejected: a change signed by a device key", g1Hash,
			[]policy.Envelope{genesis, signed(v2, rootB, chainB.links[:1])}, reject(policy.CodeRosterSignerWeak)),
		selfPinned("rejected: the genesis signed by a device key", g1, rootA, chainA.links[:1], reject(policy.CodeRosterSignerWeak)),
		selfPinned("rejected: the genesis signed by a chain it does not list", g1, passC, chainC.links, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by a chain that is not an administrator", g1Hash,
			[]policy.Envelope{genesis, signed(v2, passC, chainC.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by the administrator it removes", g1Hash,
			[]policy.Envelope{genesis, signed(v2RemoveB, passB, chainB.links), signed(v3ByRemoved, passB, chainB.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		selfPinned("rejected: an empty administrator list", emptyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: administrators not sorted by userId", unsortedGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a duplicate administrator", duplicateGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: more than 64 administrators", tooManyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a genesis that has a prevHash", prevOnGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
	}

	// Each revocation document on its own, against the genesis state.
	standalone := func(name string, env policy.Envelope, expect rosterExpect) revocationCase {
		return revocationCase{Name: name, Envelope: env, Expect: expect}
	}
	accept := rosterExpect{Accept: true}
	return rosterFile{Format: formatName, Suite: "admin-roster", Genesis: rosterGenesis{Hash: g1Hash, Envelope: genesis}, Cases: cases, Revocations: []revocationCase{
		standalone("accepted: a self-revocation of a passkey by a device key of the chain", revSelfPassA, accept),
		standalone("accepted: an administrator's Passkey revokes another user's key", revAdminPassA, accept),
		standalone("accepted: a chain root revoked at its canonical head", revRootB, accept),
		standalone("accepted: a session key within its delegation revokes a device key", revSessionL, accept),
		standalone("rejected: a forged position", revForged, reject(policy.CodeRevocationPosition)),
		standalone("rejected: a key revoking itself", revBySelf, reject(policy.CodeRevocationInvalid)),
		standalone("rejected: a chain that is not an administrator", revOutsider, reject(policy.CodeSignerNotInPreviousSet)),
		standalone("rejected: a session key whose delegation had expired at the issuedAt", revSessionExpired, reject(policy.CodeSessionKeyExpired)),
		standalone("rejected: a roster version other than the state's", revLate, reject(policy.CodeRevocationInvalid)),
		standalone("rejected: a roster version not in the chain", revNotForRoster, reject(policy.CodeRevocationInvalid)),
	}}
}
