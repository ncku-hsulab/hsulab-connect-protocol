package policy

import (
	"crypto/sha256"
	"maps"
	"slices"
)

// TypeKeyRevocation is the `type` of a hsulab.key-revocation/1 document. It revokes a key for device access (SSH, grants,
// what a machine accepts from a key). It is NOT roster input: the roster is self-contained (roster.go), so no revocation
// can change which administrators a roster names or which of their signatures count. A stolen key can therefore hurt
// only its own user, whose device-access positions a document can then lower.
const TypeKeyRevocation = "hsulab.key-revocation/1"

// KeyRevocation is hsulab.key-revocation/1. It says that keyId, a device or passkey key of userId's chain, stops
// counting from chain position RevokedAtChainSeq (the chain length, with RevokedAtHeadHash the head at that length).
// RosterVersion names the roster version whose administrators sign an admin-path revocation (it is 0 when no roster
// applies, and then no admin path exists). IssuedAt is the time of signature. A session key delegation is checked at it.
//
// It is signed by exactly one key of one of two kinds:
//   - another key of the same user's chain, of any type (a session key included). The chain must be pinned for that
//     user by the caller (userPins). This is the self path. It needs no roster. A key cannot revoke itself.
//   - a Passkey of an administrator of the roster state the caller passes, whose version must be RosterVersion (or
//     1 for version 0). This is the admin path. The envelope must carry the user's chain proof, which the position is
//     checked against: the administrator attests the key, and the proof confirms the position.
type KeyRevocation struct {
	Type              string    `json:"type"`
	UserID            string    `json:"userId"`
	KeyID             string    `json:"keyId"`
	RevokedAtChainSeq uint64    `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string    `json:"revokedAtHeadHash"`
	RosterVersion     uint64    `json:"rosterVersion"`
	IssuedAt          Timestamp `json:"issuedAt"`
}

// isHash32 reports whether s is a base64url SHA-256 hash.
func isHash32(s string) bool {
	raw, err := DecodeBase64URL(s)
	return err == nil && len(raw) == sha256.Size
}

// RejectedRevocation is a revocation document that did not verify or was refused by the set. It is not counted, and it
// does not fail the set, so a forged document cannot hold a valid one back. Index is its position in the argument of
// ResolveRevocations.
type RejectedRevocation struct {
	Index  int
	Code   string
	Detail string
}

// RevocationSet is the result of ResolveRevocations: the chain position of every key that valid documents revoke. Each
// key keeps the minimum position over them, so adding a valid document can only lower a position.
type RevocationSet struct {
	chain    map[string]RevokedKey
	rejected []RejectedRevocation
}

// ChainRevoked returns the revoked keys with their positions, one minimum per key. It is a copy.
func (s RevocationSet) ChainRevoked() map[string]RevokedKey {
	if s.chain == nil {
		return map[string]RevokedKey{}
	}
	return maps.Clone(s.chain)
}

// Rejected lists the documents that were not counted, in their input order.
func (s RevocationSet) Rejected() []RejectedRevocation { return slices.Clone(s.rejected) }

// addChain keeps the lower position: the smaller ChainSeq, then the smaller head for a tie.
func (s *RevocationSet) addChain(keyID string, pos RevokedKey) {
	cur, ok := s.chain[keyID]
	if !ok || pos.ChainSeq < cur.ChainSeq || (pos.ChainSeq == cur.ChainSeq && pos.HeadHash < cur.HeadHash) {
		s.chain[keyID] = pos
	}
}

func (s *RevocationSet) reject(index int, err error) {
	code := CodeOf(err)
	if code == "" {
		code = CodeRevocationInvalid
	}
	s.rejected = append(s.rejected, RejectedRevocation{Index: index, Code: code, Detail: err.Error()})
}

// parseKeyRevocation decodes a revocation payload strictly and checks its fields. It checks no signature.
func parseKeyRevocation(env Envelope) (KeyRevocation, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return KeyRevocation{}, err
	}
	var doc KeyRevocation
	if err := decodeStrict(raw, &doc); err != nil {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "key revocation: %v", err)
	}
	if doc.Type != TypeKeyRevocation {
		return KeyRevocation{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if !uuidPattern.MatchString(doc.UserID) {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "revocation userId is not a UUID")
	}
	if !keyIDPattern.MatchString(doc.KeyID) {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "revocation keyId is not a key ID")
	}
	if doc.RevokedAtChainSeq < 1 || !isHash32(doc.RevokedAtHeadHash) {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "revocation needs a chain position of at least 1 and a head hash")
	}
	if doc.IssuedAt.IsZero() {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "revocation issuedAt is required")
	}
	return doc, nil
}

// userChainProof returns the one chain proof of userID in env. A revocation needs exactly one, since that proof is what
// its position is checked against.
func userChainProof(env Envelope, userID string) ([]Envelope, error) {
	var found []Envelope
	matches := 0
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 {
			continue
		}
		id, err := chainUserID(proof.Links)
		if err != nil {
			return nil, err
		}
		if id == userID {
			matches++
			found = proof.Links
		}
	}
	if matches != 1 {
		return nil, fail(CodeRevocationInvalid, "a revocation needs exactly one chain proof of the revoked user, got %d", matches)
	}
	return found, nil
}

// checkRevocationPosition verifies the signed position against the user's chain: the prefix of length RevokedAtChainSeq
// replays, its head is RevokedAtHeadHash, and the key is a member there. A position the chain does not have is refused.
func (v Verifier) checkRevocationPosition(doc KeyRevocation, links []Envelope) error {
	n := doc.RevokedAtChainSeq
	if n > uint64(len(links)) {
		return fail(CodeRevocationPosition, "chain proof has %d links, the revocation names position %d", len(links), n)
	}
	prefix, err := v.replayState(doc.UserID, links[:n], nil, true)
	if err != nil {
		return fail(CodeRevocationPosition, "chain proof up to the position does not replay: %v", err)
	}
	if prefix.HeadHash != doc.RevokedAtHeadHash {
		return fail(CodeRevocationPosition, "head hash at chain position %d is not the one signed", n)
	}
	_, inKeys := findKey(prefix.Keys, doc.KeyID)
	_, inMachines := findKey(prefix.Machines, doc.KeyID)
	if !inKeys && !inMachines {
		return fail(CodeRevocationPosition, "key %s is not a member of the chain at position %d", doc.KeyID, n)
	}
	return nil
}

// ownsSigner reports whether k belongs to the chain: a member key, or a session key delegated by a member.
func (c DeviceChain) ownsSigner(k PinnedKey) bool {
	if _, ok := findKey(c.Keys, k.ID); ok {
		return true
	}
	if k.Session == nil {
		return false
	}
	_, ok := findKey(c.Keys, k.Session.PasskeyKeyID)
	return ok
}

// userPinsFor returns the pinned chains of userID.
func userPinsFor(pins []SignerChain, userID string) []SignerChain {
	var out []SignerChain
	for _, p := range pins {
		if p.UserID == userID {
			out = append(out, p)
		}
	}
	return out
}

// checkedRevocation is a revocation that verified on its own. signer is the key that signed it, and self is whether it
// was signed on the self path (by a key of the revoked user's chain).
type checkedRevocation struct {
	doc    KeyRevocation
	signer string
	self   bool
}

// verifyRevocation checks one revocation document: its shape, its single signature, its position, and its signer by
// the rules in KeyRevocation. The self path is tried first, against the pinned chains of the user. The admin path
// follows, against roster's administrators. Without a roster, the admin path does not apply.
func (v Verifier) verifyRevocation(env Envelope, roster RosterState, userPins []SignerChain) (checkedRevocation, error) {
	doc, err := parseKeyRevocation(env)
	if err != nil {
		return checkedRevocation{}, err
	}
	if len(env.Signatures) != 1 {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "a revocation carries exactly one signature, got %d", len(env.Signatures))
	}
	links, err := userChainProof(env, doc.UserID)
	if err != nil {
		return checkedRevocation{}, err
	}
	owner, err := v.replayState(doc.UserID, links, nil, true)
	if err != nil {
		return checkedRevocation{}, err
	}
	if err := v.checkRevocationPosition(doc, links); err != nil {
		return checkedRevocation{}, err
	}

	// Self path: a key of the user's own pinned chain. Only the chain's pin is needed, not the roster.
	if pins := userPinsFor(userPins, doc.UserID); len(pins) > 0 {
		_, signers, err := v.verifySigners(env, pins, nil, nil, doc.IssuedAt.Time)
		if err == nil && len(signers) == 1 && owner.ownsSigner(signers[0]) {
			if signers[0].ID == doc.KeyID {
				return checkedRevocation{}, fail(CodeRevocationInvalid, "key %s cannot revoke itself", doc.KeyID)
			}
			return checkedRevocation{doc: doc, signer: signers[0].ID, self: true}, nil
		}
	}

	// Admin path: a Passkey of an administrator of the roster version the document names. Version 0 names the genesis.
	if max(doc.RosterVersion, 1) != roster.Version {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "an administrator revocation names roster version %d, the state is %d", doc.RosterVersion, roster.Version)
	}
	_, signers, err := v.verifySigners(env, roster.Admins, nil, nil, doc.IssuedAt.Time)
	if err != nil {
		return checkedRevocation{}, err
	}
	if len(signers) != 1 || signers[0].Type != KeyTypeWebAuthn {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "an administrator revocation needs an administrator's Passkey")
	}
	if signers[0].ID == doc.KeyID {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "key %s cannot revoke itself", doc.KeyID)
	}
	return checkedRevocation{doc: doc, signer: signers[0].ID}, nil
}

// VerifyKeyRevocation verifies one revocation document for acceptance on a device. It returns the document if it is
// valid. roster is the current administrator state (zero when none is known; the admin path is then unavailable).
// userPins are the pinned chains the caller trusts for the revoked user; the self path needs them, and nothing else
// from the roster. The self path does not read roster at all.
func (v Verifier) VerifyKeyRevocation(env Envelope, roster RosterState, userPins []SignerChain) (KeyRevocation, error) {
	c, err := v.verifyRevocation(env, roster, userPins)
	if err != nil {
		return KeyRevocation{}, err
	}
	return c.doc, nil
}

// ResolveRevocations verifies revocation documents and returns the set of chain positions they establish. A document
// that fails VerifyKeyRevocation is reported in Rejected and not counted. Then one more rule applies to self-path
// documents: a self-path revocation by a key that some valid document revokes at a position at or before the
// revocation's own position is refused (signer_revoked). Its signer had already been revoked when it signed.
//
// The rule is applied once over the documents that verified on their own. A mutual pair, where each key revokes the
// other, therefore does not leave both revoked: the document whose signer was revoked earlier is refused, and the
// other stands. A caller that needs both revoked must use the admin path.
//
// The result does not depend on the order of revocations. It is a device-access input only (see TypeKeyRevocation).
func (v Verifier) ResolveRevocations(roster RosterState, userPins []SignerChain, revocations []Envelope) RevocationSet {
	set := RevocationSet{chain: map[string]RevokedKey{}}
	var valid []checkedRevocation
	var indexes []int
	for i, env := range revocations {
		c, err := v.verifyRevocation(env, roster, userPins)
		if err != nil {
			set.reject(i, err)
			continue
		}
		valid = append(valid, c)
		indexes = append(indexes, i)
	}

	earliest := map[string]uint64{}
	for _, c := range valid {
		if cur, ok := earliest[c.doc.KeyID]; !ok || c.doc.RevokedAtChainSeq < cur {
			earliest[c.doc.KeyID] = c.doc.RevokedAtChainSeq
		}
	}
	for j, c := range valid {
		if at, revoked := earliest[c.signer]; c.self && revoked && at <= c.doc.RevokedAtChainSeq {
			set.reject(indexes[j], fail(CodeSignerRevoked, "signer %s was revoked at chain position %d, at or before this revocation's position %d", c.signer, at, c.doc.RevokedAtChainSeq))
			continue
		}
		set.addChain(c.doc.KeyID, RevokedKey{ChainSeq: c.doc.RevokedAtChainSeq, HeadHash: c.doc.RevokedAtHeadHash})
	}
	slices.SortFunc(set.rejected, func(a, b RejectedRevocation) int { return a.Index - b.Index })
	return set
}
