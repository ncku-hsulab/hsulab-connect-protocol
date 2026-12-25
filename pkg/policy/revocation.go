package policy

import (
	"crypto/sha256"
	"slices"
	"strings"
)

// TypeKeyRevocation is the `type` of a hsulab.key-revocation/1 document. It revokes a key for device access (SSH, grants,
// what a machine accepts from a key). A revocation only lowers what a machine accepts. The administrators who may sign an
// administrator-path revocation are not decided here: the caller supplies that set (see VerifyKeyRevocation).
const TypeKeyRevocation = "hsulab.key-revocation/1"

// KeyRevocation is hsulab.key-revocation/1. It says that keyId, a device or passkey key of userId's chain, stops
// counting from chain position RevokedAtChainSeq (the chain length, with RevokedAtHeadHash the head at that length).
// IssuedAt is the time of signature. A session key delegation is checked at it.
//
// It is signed by exactly one key of one of two kinds:
//   - another key of the same user's chain, of any type (a session key included). The chain must be pinned for that
//     user by the caller (userPins). This is the self path. A key cannot revoke itself, and a Passkey or a chain root
//     can be revoked only by a Passkey of the same chain.
//   - a Passkey in the pinned chain of an administrator. The caller supplies the administrator set (the user IDs that
//     Portal's signed directory lists as administrators) and the pinned chains of those users (userPins). This is the
//     admin path.
//
// Both paths need the revoked user's chain proof in the envelope. The position is checked against it.
type KeyRevocation struct {
	Type              string    `json:"type"`
	UserID            string    `json:"userId"`
	KeyID             string    `json:"keyId"`
	RevokedAtChainSeq uint64    `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string    `json:"revokedAtHeadHash"`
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

// RevocationSet is the result of ResolveRevocations: the chain position of every key that valid documents revoke, for
// the member each document names. Each key keeps the minimum position over them, so adding a valid document can only
// lower a position.
type RevocationSet struct {
	chain    Revocations
	rejected []RejectedRevocation
}

// ChainRevoked returns the revoked keys of each member with their positions, one minimum per key.
func (s RevocationSet) ChainRevoked() Revocations { return s.chain }

// Rejected lists the documents that were not counted, in their input order.
func (s RevocationSet) Rejected() []RejectedRevocation { return slices.Clone(s.rejected) }

// addChain keeps the lower position: the smaller ChainSeq, then the smaller head for a tie.
func (s *RevocationSet) addChain(userID, keyID string, pos RevokedKey) {
	cur, ok := s.chain.Of(userID)[keyID]
	if !ok || pos.ChainSeq < cur.ChainSeq || (pos.ChainSeq == cur.ChainSeq && pos.HeadHash < cur.HeadHash) {
		s.chain = s.chain.With(userID, keyID, pos)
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
	_, prefix, err := v.ReplayChain(links[:n], nil)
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

// adminPinsFor returns the pinned chains of the users that admins lists. A nil admins set lists no one.
func adminPinsFor(pins []SignerChain, admins map[string]bool) []SignerChain {
	var out []SignerChain
	for _, p := range pins {
		if admins[p.UserID] {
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

// targetNeedsPasskey reports whether keyID is the chain root or a Passkey of owner's chain. Only a Passkey may revoke
// those; a session key or a device key may not.
func targetNeedsPasskey(owner DeviceChain, keyID string) bool {
	if len(owner.Keys) > 0 && owner.Keys[0].ID == keyID {
		return true
	}
	k, ok := findKey(owner.Keys, keyID)
	return ok && k.Type == KeyTypeWebAuthn
}

// verifyRevocation checks one revocation document: its shape, its single signature, its position, and its signer by the
// rules in KeyRevocation. The self path is tried first, against the pinned chains of the user. The admin path follows,
// against the pinned chains of the users in admins. admins is the caller's administrator set (user IDs); a nil or empty
// set means there is no administrator path.
func (v Verifier) verifyRevocation(env Envelope, admins map[string]bool, userPins []SignerChain) (checkedRevocation, error) {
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
	_, owner, err := v.ReplayChain(links, nil)
	if err != nil {
		return checkedRevocation{}, err
	}
	if err := v.checkRevocationPosition(doc, links); err != nil {
		return checkedRevocation{}, err
	}

	// Self path: a key of the user's own pinned chain.
	if pins := userPinsFor(userPins, doc.UserID); len(pins) > 0 {
		_, signers, err := v.verifySigners(env, pins, nil, nil, v.now())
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

	// Admin path: a Passkey in the pinned chain of an administrator the caller lists.
	pins := adminPinsFor(userPins, admins)
	if len(pins) == 0 {
		return checkedRevocation{}, fail(CodeRevocationInvalid, "an administrator revocation needs a pinned chain of a listed administrator")
	}
	_, signers, err := v.verifySigners(env, pins, nil, nil, v.now())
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

// VerifyKeyRevocation verifies one revocation document for acceptance on a device and returns it if it is valid.
//
// admins is the administrator set the caller trusts: the user IDs that Portal's signed directory lists as administrators.
// The caller is responsible for obtaining it from a verified directory snapshot. userPins are the pinned chains the caller
// trusts. The self path needs the revoked user's chains in it. The admin path needs the chains of the listed administrators
// in it, and it refuses a signer whose chain is not pinned for a listed user. A Passkey or chain-root target can be revoked
// only by a Passkey. Delegation expiry is judged by the verifier's clock.
func (v Verifier) VerifyKeyRevocation(env Envelope, admins map[string]bool, userPins []SignerChain) (KeyRevocation, error) {
	c, err := v.verifyRevocation(env, admins, userPins)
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
// It is for DEVICE ACCESS ONLY. It merges with signed documents under the same minimum-position rule, so it can only
// remove trust, and a signed document can still lower the position.
type UnsignedRevocation struct {
	UserID   string `json:"userId"`
	KeyID    string `json:"keyId"`
	ChainSeq uint64 `json:"chainSeq"`
	HeadHash string `json:"headHash"`
}

func (u UnsignedRevocation) validate() error {
	if !uuidPattern.MatchString(u.UserID) {
		return fail(CodeRevocationInvalid, "unsigned revocation userId is not a UUID")
	}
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
// admins and userPins are as in VerifyKeyRevocation and apply to every signed document.
//
// Both inputs merge under one rule: each key of a member keeps the minimum position over every valid input. A signed
// document can lower a position, and an unsigned one can lower it too, so each can only remove trust.
//
// One more rule applies to self-path documents: a self-path revocation by a key that some valid input revokes in the
// same chain at a position at or before the revocation's own position is refused (signer_revoked). The rule is applied
// once over the inputs that are valid on their own, so the result does not depend on their order. A mutual pair, where
// each key revokes the other, is one-sided: the document whose signer was revoked earlier is refused, and the other
// stands.
//
// Persistence residual. An unsigned position is taken as served. A fresh verifier therefore trusts whatever the server
// returns for unsigned entries. A verifier must persist the positions it has seen and feed them back as unsigned on
// later calls, and it must never store a higher position over a lower one. That keeps a restored or replayed older
// response from raising trust. The persisted state is then the verifier's own storage, not a server's word.
func (v Verifier) ResolveRevocations(admins map[string]bool, userPins []SignerChain, revocations []Envelope, unsigned []UnsignedRevocation) RevocationSet {
	set := RevocationSet{chain: Revocations{}}
	var valid []checkedRevocation
	var indexes []int
	for i, env := range revocations {
		c, err := v.verifyRevocation(env, admins, userPins)
		if err != nil {
			set.reject(SourceSigned, i, err)
			continue
		}
		valid = append(valid, c)
		indexes = append(indexes, i)
	}

	type member struct{ userID, keyID string }
	earliest := map[member]uint64{}
	note := func(k member, seq uint64) {
		if cur, ok := earliest[k]; !ok || seq < cur {
			earliest[k] = seq
		}
	}
	for _, c := range valid {
		note(member{c.doc.UserID, c.doc.KeyID}, c.doc.RevokedAtChainSeq)
	}
	for i, u := range unsigned {
		if err := u.validate(); err != nil {
			set.reject(SourceUnsigned, i, err)
			continue
		}
		note(member{u.UserID, u.KeyID}, u.ChainSeq)
	}

	for j, c := range valid {
		if at, revoked := earliest[member{c.doc.UserID, c.signer}]; c.self && revoked && at <= c.doc.RevokedAtChainSeq {
			set.reject(SourceSigned, indexes[j], fail(CodeSignerRevoked, "signer %s was revoked at chain position %d, at or before this revocation's position %d", c.signer, at, c.doc.RevokedAtChainSeq))
			continue
		}
		set.addChain(c.doc.UserID, c.doc.KeyID, RevokedKey{ChainSeq: c.doc.RevokedAtChainSeq, HeadHash: c.doc.RevokedAtHeadHash})
	}
	for _, u := range unsigned {
		if u.validate() == nil {
			set.addChain(u.UserID, u.KeyID, RevokedKey{ChainSeq: u.ChainSeq, HeadHash: u.HeadHash})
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
