package policy

import (
	"crypto/sha256"
	"maps"
	"slices"
	"strings"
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
//   - a Passkey of an administrator of a roster version at or before the current one. RosterVersion names that version
//     (1 for version 0). This is the admin path. The signer must have been an administrator at RosterVersion, and must
//     not be a revoked signer of the CURRENT roster. So an administrator's revocation of an older version still counts
//     after the roster advances, unless that administrator has since been revoked. The envelope must carry the user's
//     chain proof, which the position is checked against: the administrator attests the key, and the proof confirms
//     the position.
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

// Sources of a RejectedRevocation: the signed documents or the unsigned entries of ResolveRevocations.
const (
	SourceSigned   = "signed"
	SourceUnsigned = "unsigned"
)

// RejectedRevocation is a revocation that is not counted: a document that did not verify, a document the set refused,
// or an unsigned entry that is malformed. It does not fail the set, so a forged document cannot hold a valid one back.
// Source says which input it came from, and Index is its position in that input.
type RejectedRevocation struct {
	Source string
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

func (s *RevocationSet) reject(source string, index int, err error) {
	code := CodeOf(err)
	if code == "" {
		code = CodeRevocationInvalid
	}
	s.rejected = append(s.rejected, RejectedRevocation{Source: source, Index: index, Code: code, Detail: err.Error()})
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

// rosterAt returns the roster state of a version: the current one, or an earlier one from history.
func rosterAt(current RosterState, history []RosterState, version uint64) (RosterState, bool) {
	if version == current.Version {
		return current, true
	}
	i := slices.IndexFunc(history, func(s RosterState) bool { return s.Version == version })
	if i < 0 {
		return RosterState{}, false
	}
	return history[i], true
}

// targetNeedsPasskey reports whether keyID is the chain root or a Passkey of owner's chain. Only a Passkey may revoke
// those; a session key or a device key may not.
func targetNeedsPasskey(owner DeviceChain, keyID string) bool {
	if len(owner.Keys) > 0 && owner.Keys[0].ID == keyID {
		return true
	}
	k, ok := findKey(owner.Keys, keyID)
	return ok && k.Type == KeyTypeWebAuthn
}

// verifyRevocation checks one revocation document: its shape, its single signature, its position, and its signer by
// the rules in KeyRevocation. The self path is tried first, against the pinned chains of the user. The admin path
// follows, against the administrators of the roster version the document names. history holds the earlier roster states
// (roster itself is current). A roster with no versions has no admin path.
//
// Both paths honor the current roster's revoked signers, with the verifier's clock for delegation expiry. The revoked
// set is the current one, not the one of the version the document names. A signer on the self path that the roster
// revokes is refused whatever its chain position, so its signature stops counting as soon as the roster lists it.
func (v Verifier) verifyRevocation(env Envelope, roster RosterState, history []RosterState, userPins []SignerChain) (checkedRevocation, error) {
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
	current := revokedKeys(roster.RevokedSigners)

	// Self path: a key of the user's own pinned chain. Only the chain's pin is needed, not the roster's administrators.
	if pins := userPinsFor(userPins, doc.UserID); len(pins) > 0 {
		_, signers, err := v.verifySigners(env, pins, current, nil, v.now())
		if err != nil && CodeOf(err) == CodeSignerRevoked {
			return checkedRevocation{}, err
		}
		if err == nil && len(signers) == 1 && owner.ownsSigner(signers[0]) {
			signer := signers[0]
			if signer.ID == doc.KeyID {
				return checkedRevocation{}, fail(CodeRevocationInvalid, "key %s cannot revoke itself", doc.KeyID)
			}
			if targetNeedsPasskey(owner, doc.KeyID) && signer.Type != KeyTypeWebAuthn {
				return checkedRevocation{}, fail(CodeRevocationInvalid, "revoking a Passkey or a chain root needs a Passkey of the same chain")
			}
			return checkedRevocation{doc: doc, signer: signer.ID, self: true}, nil
		}
	}

	// Admin path: a Passkey of an administrator of the roster version the document names (version 0 names the genesis).
	// That version may be earlier than the current one, but not later.
	version := max(doc.RosterVersion, 1)
	if version > roster.Version {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "an administrator revocation names roster version %d, after the current version %d", doc.RosterVersion, roster.Version)
	}
	named, ok := rosterAt(roster, history, version)
	if !ok {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "no roster state for version %d", version)
	}
	_, signers, err := v.verifySigners(env, named.Admins, current, nil, v.now())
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
// valid. roster is the current roster state, zero when none is known, and history holds the earlier states that an
// administrator revocation may name (ResolveRosterHistory returns them; nil means only roster is known). userPins are
// the pinned chains the caller trusts for the revoked user, and the self path needs them. The self path needs no
// administrator set. The admin path takes the administrators of the version the document names, which may be earlier
// than roster's version, and it refuses a signer that roster revokes. A Passkey or chain-root target can be revoked only
// by a Passkey. Delegation expiry is judged by the verifier's clock.
func (v Verifier) VerifyKeyRevocation(env Envelope, roster RosterState, history []RosterState, userPins []SignerChain) (KeyRevocation, error) {
	c, err := v.verifyRevocation(env, roster, history, userPins)
	if err != nil {
		return KeyRevocation{}, err
	}
	return c.doc, nil
}

// UnsignedRevocation is a revocation with no signature. It is for a verifier's OWN persisted state only: the positions
// the verifier has itself seen and stored, fed back on later calls. Sources of unsigned positions (Connect, a server, a
// relay, a database) must never be fed in as UnsignedRevocation. A verifier takes an unsigned position as served, so
// any unsigned input is trusted outright. Production revocations recorded before signed documents existed go through
// the verifier's own persisted state, not directly from a source.
// It is for DEVICE ACCESS ONLY, never roster input. It merges with signed documents under the same minimum-position
// rule, so it can only remove trust, and a signed document can still lower the position.
type UnsignedRevocation struct {
	KeyID    string `json:"keyId"`
	ChainSeq uint64 `json:"chainSeq"`
	HeadHash string `json:"headHash"`
}

func (u UnsignedRevocation) validate() error {
	if !keyIDPattern.MatchString(u.KeyID) {
		return fail(CodeRevocationInvalid, "unsigned revocation keyId is not a key ID")
	}
	if u.ChainSeq < 1 || !isHash32(u.HeadHash) {
		return fail(CodeRevocationInvalid, "unsigned revocation of %s needs a chain position of at least 1 and a head hash", u.KeyID)
	}
	return nil
}

// ResolveRevocations returns the set of chain positions that revocations establish for device access. It takes two
// inputs, and both are device-access only:
//
//   - revocations are signed hsulab.key-revocation/1 envelopes. A document that fails VerifyKeyRevocation is reported
//     in Rejected and not counted.
//   - unsigned are UnsignedRevocation entries. A malformed one is reported and not counted.
//
// Both merge under one rule: each key keeps the minimum position over every valid input. A signed document can lower a
// position, and an unsigned one can lower it too, so each can only remove trust.
//
// One more rule applies to self-path documents: a self-path revocation by a key that some valid input revokes at a
// position at or before the revocation's own position is refused (signer_revoked). The rule is applied once over the
// inputs that are valid on their own, so the result does not depend on their order. A mutual pair, where each key
// revokes the other, is one-sided: the document whose signer was revoked earlier is refused, and the other stands.
//
// Persistence residual. An unsigned position is taken as served. A fresh verifier therefore trusts whatever the server
// returns for unsigned entries. A verifier must persist the positions it has seen and feed them back as unsigned on
// later calls, and it must never store a higher position over a lower one. That keeps a restored or replayed older
// response from raising trust. The persisted state is then the verifier's own storage, not a server's word.
func (v Verifier) ResolveRevocations(roster RosterState, history []RosterState, userPins []SignerChain, revocations []Envelope, unsigned []UnsignedRevocation) RevocationSet {
	set := RevocationSet{chain: map[string]RevokedKey{}}
	var valid []checkedRevocation
	var indexes []int
	for i, env := range revocations {
		c, err := v.verifyRevocation(env, roster, history, userPins)
		if err != nil {
			set.reject(SourceSigned, i, err)
			continue
		}
		valid = append(valid, c)
		indexes = append(indexes, i)
	}

	earliest := map[string]uint64{}
	note := func(keyID string, seq uint64) {
		if cur, ok := earliest[keyID]; !ok || seq < cur {
			earliest[keyID] = seq
		}
	}
	for _, c := range valid {
		note(c.doc.KeyID, c.doc.RevokedAtChainSeq)
	}
	for i, u := range unsigned {
		if err := u.validate(); err != nil {
			set.reject(SourceUnsigned, i, err)
			continue
		}
		note(u.KeyID, u.ChainSeq)
	}

	for j, c := range valid {
		if at, revoked := earliest[c.signer]; c.self && revoked && at <= c.doc.RevokedAtChainSeq {
			set.reject(SourceSigned, indexes[j], fail(CodeSignerRevoked, "signer %s was revoked at chain position %d, at or before this revocation's position %d", c.signer, at, c.doc.RevokedAtChainSeq))
			continue
		}
		set.addChain(c.doc.KeyID, RevokedKey{ChainSeq: c.doc.RevokedAtChainSeq, HeadHash: c.doc.RevokedAtHeadHash})
	}
	for _, u := range unsigned {
		if u.validate() == nil {
			set.addChain(u.KeyID, RevokedKey{ChainSeq: u.ChainSeq, HeadHash: u.HeadHash})
		}
	}
	slices.SortFunc(set.rejected, func(a, b RejectedRevocation) int {
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		return a.Index - b.Index
	})
	return set
}
