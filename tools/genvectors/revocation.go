package main

import (
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- device-access revocations (hsulab.key-revocation/1) ----
//
// User A: passkey root A, passkey A2 (added by A), laptop (added by A, link 2), phone (added by the laptop, link 3).
// User B is an administrator: passkey root B, laptop B (link 1). otherUserC is neither pinned nor an administrator.
// Every case names its administrator set (Admins, the user IDs a verified Portal directory lists). userPins holds the
// chains of A and B. Replay reads no clock, except that revocations judge delegation expiry by the verifier's clock.

const otherUserC = "d4e5f6a7-1b2c-4d3e-8f90-a1b2c3d4e5f6"

// revocationCase checks one hsulab.key-revocation/1 document against the administrator set Admins (user IDs) and the
// pinned chains of the file. now overrides the file's clock when set.
type revocationCase struct {
	Name     string           `json:"name"`
	Admins   []string         `json:"admins"`
	Now      string           `json:"now,omitempty"`
	Envelope policy.Envelope  `json:"envelope"`
	Expect   revocationExpect `json:"expect"`
}

type revocationExpect struct {
	Accept bool   `json:"accept,omitempty"`
	Reject string `json:"reject,omitempty"`
}

// setCase checks ResolveRevocations: the positions a set of documents and unsigned entries establishes, and the inputs
// it refused. Admins is the administrator set the set is resolved with.
type setCase struct {
	Name        string                      `json:"name"`
	Admins      []string                    `json:"admins"`
	Revocations []policy.Envelope           `json:"revocations"`
	Unsigned    []policy.UnsignedRevocation `json:"unsigned"`
	Expect      setExpect                   `json:"expect"`
}

type setExpect struct {
	ChainRevoked policy.Revocations `json:"chainRevoked,omitempty"`
	Rejected     []rejectedJSON     `json:"rejected,omitempty"`
}

type rejectedJSON struct {
	Source string `json:"source,omitempty"`
	Index  int    `json:"index"`
	Code   string `json:"code"`
}

type revocationFile struct {
	Format string `json:"format"`
	Suite  string `json:"suite"`
	// Now is the verifier clock of the revocation checks (delegation expiry is judged by it).
	Now            string               `json:"now"`
	UserPins       []policy.SignerChain `json:"userPins"`
	Revocations    []revocationCase     `json:"revocations"`
	RevocationSets []setCase            `json:"revocationSets"`
}

// newPasskeyChain starts a chain rooted at a Passkey: its first link is the root document, signed by the passkey with
// user verification (the signed root of PROTOCOL.md 12.1). Its root is the passkey.
func newPasskeyChain(userID string, passkey keyPair, name string) *userChain {
	rootDoc := rootDocPayloadFor(userID, label("credential: "+name), passkey)
	return &userChain{
		userID: userID,
		root:   passkey,
		links:  []policy.Envelope{policy.NewEnvelope(rootDoc, passkey.assert(rootDoc, assertionOpts{}))},
		head:   policy.HashBase64URL(rootDoc),
	}
}

func revocationVectors() revocationFile {
	revAt := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	sessAt := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	rnow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	afterSessionLife := time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour

	// User A: passkey root A, passkey A2 added by A (link 1), laptop added by A (link 2), phone added by the laptop (link 3).
	passA := es256Passkey("revocation passkey A")
	chainA := newPasskeyChain(userA, passA, "revocation passkey A")
	passA2 := es256Passkey("revocation passkey A2")
	chainA.add(passA, passA2, "revocation passkey A2")
	laptopA := ed25519Key("revocation laptop A")
	chainA.add(passA, laptopA, "revocation laptop A")
	phoneA := ed25519Key("revocation phone A")
	chainA.add(laptopA, phoneA, "revocation phone A")

	// User B, an administrator: passkey root B, laptop B (link 1).
	passB := es256Passkey("revocation passkey B")
	chainB := newPasskeyChain(userB, passB, "revocation passkey B")
	laptopB := ed25519Key("revocation laptop B")
	chainB.add(passB, laptopB, "revocation laptop B")

	// Not pinned and not an administrator.
	passC := es256Passkey("revocation passkey C")
	chainC := newPasskeyChain(otherUserC, passC, "revocation passkey C")

	pinA, pinB := chainA.pin(), chainB.pin()
	browser := newSessionKey("revocation browser")

	// signedBy is the payload signed by signer, with one chain proof per list in proofs.
	signedBy := func(payload []byte, signer keyPair, proofs ...[]policy.Envelope) policy.Envelope {
		env := policy.NewEnvelope(payload, signer.sign(payload))
		for _, links := range proofs {
			env.Chains = append(env.Chains, policy.ChainProof{Links: links})
		}
		return env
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
	revDoc := func(userID, keyID string, seq uint64, head string, at time.Time) []byte {
		return mustJSON(policy.KeyRevocation{
			Type: policy.TypeKeyRevocation, UserID: userID, KeyID: keyID,
			RevokedAtChainSeq: seq, RevokedAtHeadHash: head, IssuedAt: policy.NewTimestamp(at),
		})
	}

	headA2 := headOf(chainA.links[:2])
	headA3 := headOf(chainA.links[:3])
	headA4 := headOf(chainA.links[:4])
	headRootA := headOf(chainA.links[:1])
	forged := policy.HashBase64URL(label("forged head"))

	// adminRev is an administrator's Passkey (B) revoking a key of A's chain. Its proofs are B's chain and A's chain.
	adminRev := func(keyID string, seq uint64, head string, at time.Time) policy.Envelope {
		return signedBy(revDoc(userA, keyID, seq, head, at), passB, chainB.links, chainA.links)
	}
	sessionRevDevice := sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, sessAt), sessAt.Add(-time.Hour), passA, chainA.links)

	adminsAB := []string{userA, userB}
	adminsB := []string{userB}
	adminsA := []string{userA}
	noAdmins := []string{}
	userPins := []policy.SignerChain{pinA, pinB}

	accepted := revocationExpect{Accept: true}
	reject := func(code string) revocationExpect { return revocationExpect{Reject: code} }
	revocationOf := func(name string, admins []string, env policy.Envelope, expect revocationExpect) revocationCase {
		return revocationCase{Name: name, Admins: admins, Envelope: env, Expect: expect}
	}

	// A document that still carries the removed rosterVersion field is refused by its exact key set.
	withRosterVersion := mustJSON(map[string]any{
		"type": policy.TypeKeyRevocation, "userId": userA, "keyId": laptopA.pin.ID,
		"revokedAtChainSeq": 3, "revokedAtHeadHash": headA3, "rosterVersion": 1, "issuedAt": policy.NewTimestamp(revAt),
	})
	// The key is spelled KeyID, which encoding/json would fold to keyId. Only the exact-key check refuses it.
	capitalKey := mustJSON(map[string]any{
		"type": policy.TypeKeyRevocation, "userId": userA, "KeyID": laptopA.pin.ID,
		"revokedAtChainSeq": 3, "revokedAtHeadHash": headA3, "issuedAt": policy.NewTimestamp(revAt),
	})

	revocations := []revocationCase{
		revocationOf("accepted: a passkey of the chain revokes a device key (self path)", adminsAB,
			signedBy(revDoc(userA, laptopA.pin.ID, 3, headA3, revAt), passA, chainA.links), accepted),
		revocationOf("accepted: the self path needs no administrator set", noAdmins,
			signedBy(revDoc(userA, laptopA.pin.ID, 3, headA3, revAt), passA, chainA.links), accepted),
		revocationOf("accepted: a session key within its delegation revokes a device key", adminsAB, sessionRevDevice, accepted),
		revocationOf("accepted: a passkey of the chain revokes the chain root (self path)", adminsAB,
			signedBy(revDoc(userA, passA.pin.ID, 1, headRootA, revAt), passA2, chainA.links), accepted),
		revocationOf("accepted: an administrator's Passkey revokes a key of another chain (admin path)", adminsAB,
			adminRev(passA.pin.ID, 3, headA3, revAt.Add(time.Hour)), accepted),
		revocationOf("accepted: an administrator listed alone revokes a key of another chain (admin path)", adminsB,
			adminRev(laptopA.pin.ID, 3, headA3, revAt), accepted),
		revocationOf("rejected: a session key whose delegation had expired at the issuedAt", adminsAB,
			sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, sessAt), sessAt.Add(-31*day), passA, chainA.links),
			reject(policy.CodeSessionKeyExpired)),
		{
			// The delegation is judged by the verifier's clock. Issued before its expiry, but the clock is past it.
			Name: "rejected: a session key whose delegation has expired by the verifier's clock", Admins: adminsAB,
			Now:      afterSessionLife.Format("2006-01-02T15:04:05Z"),
			Envelope: sessionSigned(revDoc(userA, laptopA.pin.ID, 3, headA3, sessAt), sessAt.Add(-time.Hour), passA, chainA.links),
			Expect:   reject(policy.CodeSessionKeyExpired),
		},
		revocationOf("rejected: a forged position", adminsAB,
			signedBy(revDoc(userA, laptopA.pin.ID, 3, forged, revAt), passA, chainA.links), reject(policy.CodeRevocationPosition)),
		revocationOf("rejected: a key revoking itself", adminsAB,
			signedBy(revDoc(userA, passA.pin.ID, 3, headA3, revAt), passA, chainA.links), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a device key of the chain cannot revoke a Passkey (self path)", adminsAB,
			signedBy(revDoc(userA, passA.pin.ID, 3, headA3, revAt), laptopA, chainA.links), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a session key cannot revoke a Passkey", adminsAB,
			sessionSigned(revDoc(userA, passA.pin.ID, 3, headA3, sessAt), sessAt.Add(-time.Hour), passA, chainA.links),
			reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a session key cannot revoke the chain root", adminsAB,
			sessionSigned(revDoc(userA, passA.pin.ID, 1, headRootA, sessAt), sessAt.Add(-time.Hour), passA, chainA.links),
			reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a chain that is neither the user's nor an administrator", adminsAB,
			signedBy(revDoc(userA, passA.pin.ID, 3, headA3, revAt), passC, chainC.links, chainA.links), reject(policy.CodeSignerNotInPreviousSet)),
		revocationOf("rejected: an administrator revocation without the user's chain proof", adminsAB,
			signedBy(revDoc(userA, passA.pin.ID, 3, headA3, revAt), passB, chainB.links), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: an administrator's device key signs an administrator revocation", adminsAB,
			signedBy(revDoc(userA, laptopA.pin.ID, 3, headA3, revAt), laptopB, chainB.links, chainA.links), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: an administrator revocation with no administrator set", noAdmins,
			adminRev(passA.pin.ID, 3, headA3, revAt), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a Passkey whose user the administrator set does not list", adminsA,
			adminRev(passA.pin.ID, 3, headA3, revAt), reject(policy.CodeSignerNotInPreviousSet)),
		revocationOf("rejected: a document that still carries rosterVersion", adminsAB,
			signedBy(withRosterVersion, passB, chainB.links, chainA.links), reject(policy.CodeRevocationInvalid)),
		revocationOf("rejected: a revocation whose key field is spelled with other capitals", adminsAB,
			signedBy(capitalKey, passA, chainA.links), reject(policy.CodeRevocationInvalid)),
	}

	// ResolveRevocations: the positions a set establishes, and the inputs it refuses.
	sets := []setCase{
		{
			Name: "accepted: two administrator documents for one key, the lower position wins", Admins: adminsAB,
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt), adminRev(passA.pin.ID, 2, headA2, revAt.Add(time.Hour))},
			Expect:      setExpect{ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}}},
		},
		{
			Name: "rejected: a self-revocation by a key that was revoked at or before its position", Admins: adminsAB,
			Revocations: []policy.Envelope{
				signedBy(revDoc(userA, laptopA.pin.ID, 3, headA3, revAt), passA, chainA.links),
				signedBy(revDoc(userA, phoneA.pin.ID, 4, headA4, revAt), laptopA, chainA.links),
			},
			Expect: setExpect{
				ChainRevoked: policy.Revocations{userA: {laptopA.pin.ID: {ChainSeq: 3, HeadHash: headA3}}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 1, Code: policy.CodeSignerRevoked}},
			},
		},
		{
			Name: "accepted: a forged document does not hold back a valid one", Admins: adminsAB,
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, forged, revAt), adminRev(passA.pin.ID, 3, headA3, revAt)},
			Expect: setExpect{
				ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 3, HeadHash: headA3}}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 0, Code: policy.CodeRevocationPosition}},
			},
		},
		{
			Name: "accepted: an unsigned position counts when no signed document revokes the key", Admins: adminsAB,
			Unsigned: []policy.UnsignedRevocation{{UserID: userA, KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: headA3}},
			Expect:   setExpect{ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 3, HeadHash: headA3}}}},
		},
		{
			Name: "accepted: a signed document lowers an unsigned position", Admins: adminsAB,
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 2, headA2, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{UserID: userA, KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: headA3}},
			Expect:      setExpect{ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}}},
		},
		{
			Name: "accepted: an unsigned position lowers a signed one", Admins: adminsAB,
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{UserID: userA, KeyID: passA.pin.ID, ChainSeq: 2, HeadHash: headA2}},
			Expect:      setExpect{ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}}},
		},
		{
			Name: "accepted: equal unsigned and signed positions keep the smaller head", Admins: adminsAB,
			Revocations: []policy.Envelope{adminRev(passA.pin.ID, 3, headA3, revAt)},
			Unsigned:    []policy.UnsignedRevocation{{UserID: userA, KeyID: passA.pin.ID, ChainSeq: 3, HeadHash: forged}},
			Expect:      setExpect{ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 3, HeadHash: min(headA3, forged)}}}},
		},
		{
			Name: "rejected: an unsigned revocation of a signer refuses a later self-revocation by that signer", Admins: adminsAB,
			Unsigned:    []policy.UnsignedRevocation{{UserID: userA, KeyID: passA.pin.ID, ChainSeq: 2, HeadHash: headA2}},
			Revocations: []policy.Envelope{signedBy(revDoc(userA, laptopA.pin.ID, 3, headA3, revAt), passA, chainA.links)},
			Expect: setExpect{
				ChainRevoked: policy.Revocations{userA: {passA.pin.ID: {ChainSeq: 2, HeadHash: headA2}}},
				Rejected:     []rejectedJSON{{Source: policy.SourceSigned, Index: 0, Code: policy.CodeSignerRevoked}},
			},
		},
		{
			// The laptop is also listed for B: that counts for B's chain only, so A's laptop still revokes A's phone.
			Name: "accepted: a revocation in one member's chain does not count in another's", Admins: adminsAB,
			Unsigned:    []policy.UnsignedRevocation{{UserID: userB, KeyID: laptopA.pin.ID, ChainSeq: 1, HeadHash: headOf(chainB.links[:1])}},
			Revocations: []policy.Envelope{signedBy(revDoc(userA, phoneA.pin.ID, 4, headA4, revAt), laptopA, chainA.links)},
			Expect: setExpect{ChainRevoked: policy.Revocations{
				userA: {phoneA.pin.ID: {ChainSeq: 4, HeadHash: headA4}},
				userB: {laptopA.pin.ID: {ChainSeq: 1, HeadHash: headOf(chainB.links[:1])}},
			}},
		},
		{
			Name: "rejected: malformed unsigned entries are reported and not counted", Admins: adminsAB,
			Unsigned: []policy.UnsignedRevocation{
				{UserID: userA, KeyID: "not a key", ChainSeq: 1, HeadHash: headA2},
				{UserID: userA, KeyID: laptopA.pin.ID, ChainSeq: 0, HeadHash: headA3},
				{KeyID: laptopA.pin.ID, ChainSeq: 3, HeadHash: headA3},
			},
			Expect: setExpect{
				ChainRevoked: policy.Revocations{},
				Rejected: []rejectedJSON{
					{Source: policy.SourceUnsigned, Index: 0, Code: policy.CodeRevocationInvalid},
					{Source: policy.SourceUnsigned, Index: 1, Code: policy.CodeRevocationInvalid},
					{Source: policy.SourceUnsigned, Index: 2, Code: policy.CodeRevocationInvalid},
				},
			},
		},
	}

	return revocationFile{
		Format:         formatName,
		Suite:          "key-revocation",
		Now:            rnow.Format("2006-01-02T15:04:05Z"),
		UserPins:       userPins,
		Revocations:    revocations,
		RevocationSets: sets,
	}
}
