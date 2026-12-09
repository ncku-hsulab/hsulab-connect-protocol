package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- administrator roster (hsulab.admin-roster/1) and device-access revocations (hsulab.key-revocation/1) ----
//
// User A: root, passkey A (added by the root), laptop (device key, link 3), phone (added by the laptop, link 4),
// passkey A2 (a second passkey of A, link 5). User B: root, passkey B. User C: root, passkey C (C is added at version 2).
// The genesis (2026-12-01) lists A and B. Version 2 (2026-12-05) lists A, B, C. Replay reads no clock.

type rosterCase struct {
	Name        string            `json:"name"`
	Verifier    verifierJSON      `json:"verifier"`
	GenesisHash string            `json:"genesisHash"`
	Envelopes   []policy.Envelope `json:"envelopes"`
	Expect      rosterExpect      `json:"expect"`
}

// rosterExpect is the outcome of a roster case: accepted with the final version, hash, administrators and revoked
// signers, or refused with a code.
type rosterExpect struct {
	Accept         bool                   `json:"accept,omitempty"`
	Reject         string                 `json:"reject,omitempty"`
	Version        uint64                 `json:"version,omitempty"`
	HeadHash       string                 `json:"headHash,omitempty"`
	Admins         []policy.SignerChain   `json:"admins,omitempty"`
	RevokedSigners []policy.RevokedSigner `json:"revokedSigners,omitempty"`
}

// revocationCase checks one hsulab.key-revocation/1 document against the roster state of the first rosterLength
// versions of rosterChain (1 when unset), and the pinned user chains userPins.
type revocationCase struct {
	Name         string           `json:"name"`
	RosterLength int              `json:"rosterLength,omitempty"`
	Envelope     policy.Envelope  `json:"envelope"`
	Expect       revocationExpect `json:"expect"`
}

type revocationExpect struct {
	Accept bool   `json:"accept,omitempty"`
	Reject string `json:"reject,omitempty"`
}

// revokedAtJSON is a chain position as a revocation document or a roster entry states it.
type revokedAtJSON struct {
	ChainSeq uint64 `json:"revokedAtChainSeq"`
	HeadHash string `json:"revokedAtHeadHash"`
}

// setCase checks ResolveRevocations: the positions a set of documents and unsigned entries establishes, and the inputs
// it refused.
type setCase struct {
	Name        string                      `json:"name"`
	Revocations []policy.Envelope           `json:"revocations"`
	Unsigned    []policy.UnsignedRevocation `json:"unsigned"`
	Expect      setExpect                   `json:"expect"`
}

type setExpect struct {
	ChainRevoked map[string]revokedAtJSON `json:"chainRevoked,omitempty"`
	Rejected     []rejectedJSON           `json:"rejected,omitempty"`
}

type rejectedJSON struct {
	Source string `json:"source,omitempty"`
	Index  int    `json:"index"`
	Code   string `json:"code"`
}

type rosterGenesis struct {
	Hash     string          `json:"hash"`
	Envelope policy.Envelope `json:"envelope"`
}

type rosterFile struct {
	Format         string               `json:"format"`
	Suite          string               `json:"suite"`
	Genesis        rosterGenesis        `json:"genesis"`
	UserPins       []policy.SignerChain `json:"userPins"`
	RosterChain    []policy.Envelope    `json:"rosterChain"`
	Cases          []rosterCase         `json:"cases"`
	Revocations    []revocationCase     `json:"revocations"`
	RevocationSets []setCase            `json:"revocationSets"`
}

// sortedRevoked returns the entries sorted by keyId, as a roster version lists them.
func sortedRevoked(entries ...policy.RevokedSigner) []policy.RevokedSigner {
	out := slices.Clone(entries)
	slices.SortFunc(out, func(a, b policy.RevokedSigner) int { return strings.Compare(a.KeyID, b.KeyID) })
	return out
}

func rosterVectors() rosterFile {
	genesisAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	changeAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	laterAt := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	revAt := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	sessAt := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	rnow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	userC := "d4e5f6a7-1b2c-4d3e-8f90-a1b2c3d4e5f6"

	rootA := ed25519Key("roster root A")
	passA := es256Passkey("roster passkey A")
	chainA := newUserChain(userA, rootA, "roster root A")
	chainA.add(rootA, passA, "roster passkey A")
	laptopA := ed25519Key("roster laptop A")
	chainA.add(rootA, laptopA, "roster laptop A")
	phoneA := ed25519Key("roster phone A")
	chainA.add(laptopA, phoneA, "roster phone A")
	passA2 := es256Passkey("roster passkey A2")
	chainA.add(rootA, passA2, "roster passkey A2")

	rootB := ed25519Key("roster root B")
	passB := es256Passkey("roster passkey B")
	chainB := newUserChain(userB, rootB, "roster root B")
	chainB.add(rootB, passB, "roster passkey B")

	rootC := ed25519Key("roster root C")
	passC := es256Passkey("roster passkey C")
	chainC := newUserChain(userC, rootC, "roster root C")
	chainC.add(rootC, passC, "roster passkey C")

	// Sorted by userId: userA < userB < userC.
	pinA, pinB, pinC := chainA.pin(), chainB.pin(), chainC.pin()
	browser := newSessionKey("roster browser")

	// signed is the payload signed by signer with one chain proof.
	signed := func(payload []byte, signer keyPair, links []policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		env.Chains = []policy.ChainProof{{Links: links}}
		return env
	}
	// multi is the payload signed by signer with one chain proof per list in proofs.
	multi := func(payload []byte, signer keyPair, proofs ...[]policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		for _, links := range proofs {
			env.Chains = append(env.Chains, policy.ChainProof{Links: links})
		}
		return env
	}
	// together collects the signatures of several envelopes over one payload.
	together := func(parts ...policy.Envelope) policy.Envelope {
		out := parts[0]
		for _, p := range parts[1:] {
			merged, err := out.Merge(p)
			if err != nil {
				panic(err)
			}
			out = merged
		}
		return out
	}
	// sessionSigned is the payload signed by the browser session key, delegated by passkey at signIn.
	sessionSigned := func(payload []byte, signIn time.Time, passkey keyPair, links []policy.Envelope) policy.Envelope {
		d := browser.delegation(passkey, signIn, 30*day)
		return policy.Envelope{
			Payload:    policy.EncodeBase64URL(payload),
			Signatures: []policy.Signature{browser.sign(payload)},
			Chains:     []policy.ChainProof{{Links: links, Delegation: &d}},
		}
	}
	// doc is a roster version. A nil revoked list is written as the empty list, which is required.
	doc := func(version uint64, prev string, at time.Time, admins []policy.SignerChain, revoked []policy.RevokedSigner) []byte {
		if revoked == nil {
			revoked = []policy.RevokedSigner{}
		}
		return mustJSON(policy.AdminRoster{
			Type: policy.TypeAdminRoster, Version: version, PrevHash: prev,
			Admins: admins, RevokedSigners: revoked, IssuedAt: policy.NewTimestamp(at),
		})
	}
	revDoc := func(userID, keyID string, seq uint64, head string, roster uint64, at time.Time) []byte {
		return mustJSON(policy.KeyRevocation{
			Type: policy.TypeKeyRevocation, UserID: userID, KeyID: keyID,
			RevokedAtChainSeq: seq, RevokedAtHeadHash: head, RosterVersion: roster, IssuedAt: policy.NewTimestamp(at),
		})
	}

	headA2 := headOf(chainA.links[:2])
	headA3 := headOf(chainA.links[:3])
	headA4 := headOf(chainA.links[:4])
	headRootA := headOf(chainA.links[:1])
	headB2 := headOf(chainB.links[:2])
	forged := policy.HashBase64URL(label("forged head"))

	passARevoked := policy.RevokedSigner{UserID: userA, KeyID: passA.pin.ID, RevokedAtChainSeq: 3, RevokedAtHeadHash: headA3}
	passAForged := policy.RevokedSigner{UserID: userA, KeyID: passA.pin.ID, RevokedAtChainSeq: 3, RevokedAtHeadHash: forged}
	laptopRevoked := policy.RevokedSigner{UserID: userA, KeyID: laptopA.pin.ID, RevokedAtChainSeq: 3, RevokedAtHeadHash: headA3}
	notMember := policy.RevokedSigner{UserID: userA, KeyID: passC.pin.ID, RevokedAtChainSeq: 3, RevokedAtHeadHash: headA3}

	adminsAB := []policy.SignerChain{pinA, pinB}
	adminsABC := []policy.SignerChain{pinA, pinB, pinC}
	adminsAC := []policy.SignerChain{pinA, pinC}

	g1 := doc(1, "", genesisAt, adminsAB, nil)
	g1Hash := policy.HashBase64URL(g1)
	genesis := signed(g1, passA, chainA.links)

	// Version 2 lists three administrators, so version 3 needs two distinct administrators to sign it.
	v2a := doc(2, g1Hash, changeAt, adminsABC, nil)
	v2aHash := policy.HashBase64URL(v2a)
	v3a := doc(3, v2aHash, laterAt, adminsAC, nil)

	v2r := doc(2, g1Hash, changeAt, adminsABC, []policy.RevokedSigner{passARevoked})
	v2rHash := policy.HashBase64URL(v2r)
	v3ok := doc(3, v2rHash, laterAt, adminsAC, []policy.RevokedSigner{passARevoked})
	v3dropped := doc(3, v2rHash, laterAt, adminsAC, nil)
	v3changed := doc(3, v2rHash, laterAt, adminsAC, []policy.RevokedSigner{passAForged})

	v2badpos := doc(2, g1Hash, changeAt, adminsABC, []policy.RevokedSigner{passAForged})
	v2notMember := doc(2, g1Hash, changeAt, adminsABC, []policy.RevokedSigner{notMember})

	// Version 2 revokes the laptop at position 3. Its phone link (link 4) is signed by the laptop, so version 3 must refuse
	// a proof that carries it. Version 2 still accepts it, since entries apply from the next version.
	v2laptop := doc(2, g1Hash, changeAt, adminsABC, []policy.RevokedSigner{laptopRevoked})
	v2laptopHash := policy.HashBase64URL(v2laptop)
	v3laptop := doc(3, v2laptopHash, laterAt, adminsABC, []policy.RevokedSigner{laptopRevoked})

	unsortedList := sortedRevoked(passARevoked, laptopRevoked)
	slices.Reverse(unsortedList)
	v2unsorted := doc(2, g1Hash, changeAt, adminsABC, unsortedList)
	v2dup := doc(2, g1Hash, changeAt, adminsABC, []policy.RevokedSigner{passARevoked, passARevoked})
	v2Far := doc(2, g1Hash, rnow.AddDate(1, 0, 0), adminsABC, nil)
	v2Session := sessionSigned(v2a, changeAt.Add(-4*time.Minute), passB, chainB.links)

	// The genesis with a non-empty revokedSigners is refused, and so is one without the field.
	genesisBad := doc(1, "", genesisAt, adminsAB, []policy.RevokedSigner{passARevoked})
	var missing map[string]any
	_ = json.Unmarshal(g1, &missing)
	delete(missing, "revokedSigners")
	missingField, _ := json.Marshal(missing)

	selfPinned := func(name string, genesisPayload []byte, signer keyPair, links []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCase{
			Name: name, Verifier: verifier(), GenesisHash: policy.HashBase64URL(genesisPayload),
			Envelopes: []policy.Envelope{signed(genesisPayload, signer, links)}, Expect: expect,
		}
	}
	rosterCaseOf := func(name, pinned string, envs []policy.Envelope, expect rosterExpect) rosterCase {
		return rosterCase{Name: name, Verifier: verifier(), GenesisHash: pinned, Envelopes: envs, Expect: expect}
	}
	reject := func(code string) rosterExpect { return rosterExpect{Reject: code} }

	// A list of 65 administrators, sorted, each with a distinct userId and root key ID.
	var many []policy.SignerChain
	for i := range 65 {
		many = append(many, policy.SignerChain{
			UserID:    fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			RootKeyID: policy.KeyIDFor(label(fmt.Sprintf("roster admin %d", i))),
		})
	}
	emptyGenesis := doc(1, "", genesisAt, []policy.SignerChain{}, nil)
	unsortedGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinB, pinA}, nil)
	duplicateGenesis := doc(1, "", genesisAt, []policy.SignerChain{pinA, pinA}, nil)
	tooManyGenesis := doc(1, "", genesisAt, many, nil)
	prevOnGenesis := doc(1, g1Hash, genesisAt, adminsAB, nil)
	wrongPrev := doc(2, policy.HashBase64URL(label("not the head")), changeAt, adminsABC, nil)
	earlyChange := doc(2, g1Hash, genesisAt.Add(-time.Hour), adminsABC, nil)
	gapChange := doc(3, g1Hash, laterAt, adminsAC, nil)
	v2RemoveB := doc(2, g1Hash, changeAt, []policy.SignerChain{pinA}, nil)
	v3ByRemoved := doc(3, policy.HashBase64URL(v2RemoveB), laterAt, []policy.SignerChain{pinA}, nil)

	// Signed by one administrator with a single proof of its chain.
	byOne := signed
	// Signed by two keys of userA (passkey A and passkey A2): one user, two keys.
	byTwoKeysOfA := together(signed(v3a, passA, chainA.links), signed(v3a, passA2, chainA.links))
	// Signed by passkey C and passkey A: two distinct administrator users.
	byTwoUsers := together(signed(v3a, passC, chainC.links), signed(v3a, passA, chainA.links))
	// Version 3 of the revoking chain, signed by passkey C and passkey B (both administrators of version 2).
	v3okTwoUsers := together(signed(v3ok, passC, chainC.links), signed(v3ok, passB, chainB.links))

	acceptedV1 := rosterExpect{Accept: true, Version: 1, HeadHash: g1Hash, Admins: adminsAB}
	acceptedV2 := rosterExpect{Accept: true, Version: 2, HeadHash: v2rHash, Admins: adminsABC, RevokedSigners: []policy.RevokedSigner{passARevoked}}

	cases := []rosterCase{
		rosterCaseOf("accepted: the genesis alone", g1Hash, []policy.Envelope{genesis}, acceptedV1),
		rosterCaseOf("accepted: two administrators, one signer, for version 2", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passB, chainB.links)},
			rosterExpect{Accept: true, Version: 2, HeadHash: v2aHash, Admins: adminsABC}),
		rosterCaseOf("accepted: three administrators, two distinct users sign version 3", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passB, chainB.links), byTwoUsers},
			rosterExpect{Accept: true, Version: 3, HeadHash: policy.HashBase64URL(v3a), Admins: adminsAC}),
		rosterCaseOf("accepted: version 2 revokes a passkey, and version 3 signed by two users carries the entry on", g1Hash,
			[]policy.Envelope{genesis, multi(v2r, passB, chainB.links, chainA.links), v3okTwoUsers},
			rosterExpect{Accept: true, Version: 3, HeadHash: policy.HashBase64URL(v3ok), Admins: adminsAC, RevokedSigners: []policy.RevokedSigner{passARevoked}}),
		rosterCaseOf("accepted: a passkey signs the version that revokes it", g1Hash,
			[]policy.Envelope{genesis, multi(v2r, passA, chainA.links)}, acceptedV2),
		rosterCaseOf("accepted: version 2 revokes the laptop, whose link 4 still counts in version 2", g1Hash,
			[]policy.Envelope{genesis, multi(v2laptop, passB, chainB.links, chainA.links)},
			rosterExpect{Accept: true, Version: 2, HeadHash: v2laptopHash, Admins: adminsABC, RevokedSigners: []policy.RevokedSigner{laptopRevoked}}),
		rosterCaseOf("accepted: a version dated a year later is not refused on replay", g1Hash,
			[]policy.Envelope{genesis, signed(v2Far, passB, chainB.links)},
			rosterExpect{Accept: true, Version: 2, HeadHash: policy.HashBase64URL(v2Far), Admins: adminsABC}),

		rosterCaseOf("rejected: a passkey revoked by version 2 signs version 3", g1Hash,
			[]policy.Envelope{genesis, multi(v2r, passB, chainB.links, chainA.links), multi(v3ok, passA, chainA.links)},
			reject(policy.CodeSignerRevoked)),
		rosterCaseOf("rejected: version 3 drops an entry of version 2", g1Hash,
			[]policy.Envelope{genesis, multi(v2r, passB, chainB.links, chainA.links), signed(v3dropped, passC, chainC.links)},
			reject(policy.CodeDocumentInvalid)),
		rosterCaseOf("rejected: version 3 changes an entry of version 2", g1Hash,
			[]policy.Envelope{genesis, multi(v2r, passB, chainB.links, chainA.links), signed(v3changed, passC, chainC.links)},
			reject(policy.CodeDocumentInvalid)),
		rosterCaseOf("rejected: an entry whose position is forged, against the proof that reaches it", g1Hash,
			[]policy.Envelope{genesis, multi(v2badpos, passB, chainB.links, chainA.links)}, reject(policy.CodeRevocationPosition)),
		rosterCaseOf("rejected: a new entry that no chain proof reaches", g1Hash,
			[]policy.Envelope{genesis, signed(v2r, passB, chainB.links)}, reject(policy.CodeRevocationPosition)),
		rosterCaseOf("rejected: a new entry whose key is not a member of the chain at its position", g1Hash,
			[]policy.Envelope{genesis, multi(v2notMember, passB, chainB.links, chainA.links)}, reject(policy.CodeRevocationPosition)),
		rosterCaseOf("rejected: a link signed by the laptop after its revoked position, in a proof of version 3", g1Hash,
			[]policy.Envelope{genesis, multi(v2laptop, passB, chainB.links, chainA.links), multi(v3laptop, passC, chainC.links, chainA.links)},
			reject(policy.CodeSignerRevoked)),
		rosterCaseOf("rejected: three administrators, one signer for version 3", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passB, chainB.links), signed(v3a, passC, chainC.links)},
			reject(policy.CodeRosterThreshold)),
		rosterCaseOf("rejected: three administrators, two keys of one user for version 3", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passB, chainB.links), byTwoKeysOfA},
			reject(policy.CodeRosterThreshold)),
		rosterCaseOf("rejected: version 2 lists its entries out of order", g1Hash,
			[]policy.Envelope{genesis, signed(v2unsorted, passB, chainB.links)}, reject(policy.CodeDocumentInvalid)),
		rosterCaseOf("rejected: version 2 lists one key twice", g1Hash,
			[]policy.Envelope{genesis, signed(v2dup, passB, chainB.links)}, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: the genesis revokes a signer", genesisBad, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: the genesis has no revokedSigners field", missingField, passA, chainA.links, reject(policy.CodeDocumentInvalid)),

		selfPinned("rejected: the genesis signed by a device key", g1, rootA, chainA.links[:1], reject(policy.CodeRosterSignerWeak)),
		selfPinned("rejected: the genesis signed by a chain it does not list", g1, passC, chainC.links, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by a session key", g1Hash,
			[]policy.Envelope{genesis, v2Session}, reject(policy.CodeRosterSignerWeak)),
		rosterCaseOf("rejected: a change signed by a device key", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, rootB, chainB.links[:1])}, reject(policy.CodeRosterSignerWeak)),
		rosterCaseOf("rejected: a change signed by a chain that is not an administrator", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passC, chainC.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: a change signed by the administrator it removes", g1Hash,
			[]policy.Envelope{genesis, byOne(v2RemoveB, passB, chainB.links), byOne(v3ByRemoved, passB, chainB.links)}, reject(policy.CodeSignerNotInPreviousSet)),
		rosterCaseOf("rejected: the genesis is not the pinned hash", v2rHash, []policy.Envelope{genesis}, reject(policy.CodeRosterPinMismatch)),
		rosterCaseOf("rejected: version 3 directly after the genesis", g1Hash,
			[]policy.Envelope{genesis, signed(gapChange, passB, chainB.links)}, reject(policy.CodePolicyVersionGap)),
		rosterCaseOf("rejected: a change whose prevHash is not the previous version", g1Hash,
			[]policy.Envelope{genesis, signed(wrongPrev, passB, chainB.links)}, reject(policy.CodePolicyPrevHashMismatch)),
		rosterCaseOf("rejected: a version replayed after itself", g1Hash,
			[]policy.Envelope{genesis, signed(v2a, passB, chainB.links), signed(v2a, passB, chainB.links)}, reject(policy.CodePolicyRollback)),
		rosterCaseOf("rejected: a change dated before the version it replaces", g1Hash,
			[]policy.Envelope{genesis, signed(earlyChange, passB, chainB.links)}, reject(policy.CodeIssuedBeforePrevious)),
		selfPinned("rejected: an empty administrator list", emptyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: administrators not sorted by userId", unsortedGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a duplicate administrator", duplicateGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: more than 64 administrators", tooManyGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
		selfPinned("rejected: a genesis that has a prevHash", prevOnGenesis, passA, chainA.links, reject(policy.CodeDocumentInvalid)),
	}

	// Revocation documents, against the roster state of rosterLength versions of rosterChain (1 is the genesis state, 2
	// is after version 2, which lists passkey A as a revoked signer at position 3). Admin path: userPins hold user A only.
	userPins := []policy.SignerChain{pinA}
	rosterChain := []policy.Envelope{genesis, multi(v2r, passB, chainB.links, chainA.links)}
	adminRev := func(keyID string, seq uint64, head string, at time.Time) policy.Envelope {
		return multi(revDoc(userA, keyID, seq, head, 1, at), passB, chainB.links, chainA.links)
	}
	sessionRevDevice := sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, sessAt), sessAt.Add(-time.Hour), passA, chainA.links)

	revocations := []revocationCase{
		{
			Name:     "accepted: a passkey of the chain revokes a device key (self path)",
			Envelope: signed(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, revAt), passA, chainA.links), Expect: revocationExpect{Accept: true},
		},
		{
			Name:     "accepted: a session key within its delegation revokes a device key",
			Envelope: sessionRevDevice, Expect: revocationExpect{Accept: true},
		},
		{
			Name:     "accepted: an administrator's Passkey revokes a key of another chain (admin path)",
			Envelope: adminRev(passA.pin.ID, 3, headA3, revAt.Add(time.Hour)), Expect: revocationExpect{Accept: true},
		},
		{
			Name:     "accepted: a passkey of the chain revokes the chain root (self path)",
			Envelope: signed(revDoc(userA, rootA.pin.ID, 1, headRootA, 1, revAt), passA, chainA.links), Expect: revocationExpect{Accept: true},
		},
		{
			Name:     "rejected: a session key whose delegation had expired at the issuedAt",
			Envelope: sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, sessAt), sessAt.Add(-31*day), passA, chainA.links),
			Expect:   revocationExpect{Reject: policy.CodeSessionKeyExpired},
		},
		{
			Name:     "rejected: a forged position",
			Envelope: signed(revDoc(userA, laptopA.pin.ID, 3, forged, 1, revAt), passA, chainA.links), Expect: revocationExpect{Reject: policy.CodeRevocationPosition},
		},
		{
			Name:     "rejected: a key revoking itself",
			Envelope: signed(revDoc(userA, passA.pin.ID, 3, headA3, 1, revAt), passA, chainA.links), Expect: revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:     "rejected: a device key of the chain cannot revoke a Passkey (self path)",
			Envelope: signed(revDoc(userA, passA.pin.ID, 3, headA3, 1, revAt), laptopA, chainA.links), Expect: revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:     "rejected: a session key cannot revoke a Passkey",
			Envelope: sessionSigned(revDoc(userA, passA.pin.ID, 3, headA3, 1, sessAt), sessAt.Add(-time.Hour), passA, chainA.links),
			Expect:   revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:     "rejected: a session key cannot revoke the chain root",
			Envelope: sessionSigned(revDoc(userA, rootA.pin.ID, 1, headRootA, 1, sessAt), sessAt.Add(-time.Hour), passA, chainA.links),
			Expect:   revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:     "rejected: a chain that is neither the user's nor an administrator",
			Envelope: multi(revDoc(userA, passA.pin.ID, 3, headA3, 1, revAt), passC, chainC.links, chainA.links), Expect: revocationExpect{Reject: policy.CodeSignerNotInPreviousSet},
		},
		{
			Name:     "rejected: an administrator revocation without the user's chain proof",
			Envelope: signed(revDoc(userA, passA.pin.ID, 3, headA3, 1, revAt), passB, chainB.links), Expect: revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:     "rejected: an administrator revocation that names another roster version",
			Envelope: multi(revDoc(userA, passA.pin.ID, 3, headA3, 2, revAt), passB, chainB.links, chainA.links), Expect: revocationExpect{Reject: policy.CodeRevocationInvalid},
		},
		{
			Name:         "rejected: a passkey listed in the roster revokes on the self path",
			RosterLength: 2, Envelope: signed(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, revAt), passA, chainA.links),
			Expect: revocationExpect{Reject: policy.CodeSignerRevoked},
		},
		{
			Name:         "rejected: a listed administrator's Passkey signs an administrator revocation",
			RosterLength: 2, Envelope: multi(revDoc(userB, passB.pin.ID, 2, headB2, 2, revAt), passA, chainA.links, chainB.links),
			Expect: revocationExpect{Reject: policy.CodeSignerRevoked},
		},
		{
			Name:         "accepted: an administrator not listed in the roster revokes at roster version 2",
			RosterLength: 2, Envelope: multi(revDoc(userA, passA.pin.ID, 3, headA3, 2, revAt), passB, chainB.links, chainA.links),
			Expect: revocationExpect{Accept: true},
		},
	}

	// ResolveRevocations: the positions a set establishes, and the inputs it refuses.
	sets := []setCase{
		{
			Name:        "accepted: two administrator documents for one key, the lower position wins",
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt), adminRev(passA.pin.ID, 2, headA2, revAt.Add(time.Hour))},
			Expect:      setExpect{ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}},
		},
		{
			Name: "rejected: a self-revocation by a key that was revoked at or before its position",
			Revocations: []policy.Envelope{
				signed(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, revAt), passA, chainA.links),
				signed(revDoc(userA, phoneA.pin.ID, 4, headA4, 1, revAt), laptopA, chainA.links),
			},
			Expect: setExpect{
				ChainRevoked: map[string]revokedAtJSON{laptopA.pin.ID: {ChainSeq: 3, HeadHash: headA3}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 1, Code: policy.CodeSignerRevoked}},
			},
		},
		{
			Name:        "accepted: a forged document does not hold back a valid one",
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, forged, revAt), adminRev(passA.pin.ID, 3, headA3, revAt)},
			Expect: setExpect{
				ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 3, HeadHash: headA3}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 0, Code: policy.CodeRevocationPosition}},
			},
		},
		{
			Name:     "accepted: an unsigned position counts when no signed document revokes the key",
			Unsigned: []policy.UnsignedRevocation{{KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: headA3}},
			Expect:   setExpect{ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 3, HeadHash: headA3}}},
		},
		{
			Name:        "accepted: a signed document lowers an unsigned position",
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 2, headA2, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: headA3}},
			Expect:      setExpect{ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}},
		},
		{
			Name:        "accepted: an unsigned position lowers a signed one",
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{KeyID: passA.pin.ID, ChainSeq: 2, HeadHash: headA2}},
			Expect:      setExpect{ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}},
		},
		{
			Name:        "accepted: equal unsigned and signed positions keep the smaller head",
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: forged}},
			Expect:      setExpect{ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 3, HeadHash: min(headA3, forged)}}},
		},
		{
			Name:        "rejected: an unsigned revocation of a signer refuses a later self-revocation by that signer",
			Unsigned:    []policy.UnsignedRevocation{{KeyID: passA.pin.ID, ChainSeq: 2, HeadHash: headA2}},
			Revocations: []policy.Envelope{signed(revDoc(userA, laptopA.pin.ID, 3, headA3, 1, revAt), passA, chainA.links)},
			Expect: setExpect{
				ChainRevoked: map[string]revokedAtJSON{passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 0, Code: policy.CodeSignerRevoked}},
			},
		},
		{
			Name: "rejected: malformed unsigned entries are reported and not counted",
			Unsigned: []policy.UnsignedRevocation{
				{KeyID: "not a key", ChainSeq: 1, HeadHash: headA2},
				{KeyID: laptopA.pin.ID, ChainSeq: 0, HeadHash: headA3},
			},
			Expect: setExpect{
				ChainRevoked: map[string]revokedAtJSON{},
				Rejected: []rejectedJSON{
					{Source: policy.SourceUnsigned, Index: 0, Code: policy.CodeRevocationInvalid},
					{Source: policy.SourceUnsigned, Index: 1, Code: policy.CodeRevocationInvalid},
				},
			},
		},
	}

	return rosterFile{
		Format:         formatName,
		Suite:          "admin-roster",
		Genesis:        rosterGenesis{Hash: g1Hash, Envelope: genesis},
		UserPins:       userPins,
		RosterChain:    rosterChain,
		Cases:          cases,
		Revocations:    revocations,
		RevocationSets: sets,
	}
}
