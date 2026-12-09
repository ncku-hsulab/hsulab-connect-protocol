package policy

import (
	"crypto/sha256"
	"maps"
	"slices"
)

// TypeKeyRevocation is the `type` of a hsulab.key-revocation/1 document. A revocation is the only source of the
// positions a verifier uses (chainRevoked and rosterRevokedAt). A server stores and relays these documents and
// cannot make a position up: every position a verifier trusts is either in a valid signed document or a legacy
// entry, which is documented below.
const TypeKeyRevocation = "hsulab.key-revocation/1"

// KeyRevocation is hsulab.key-revocation/1. It says that keyId, a device or passkey key of userId's chain, stops
// counting from chain position RevokedAtChainSeq (the chain length at revocation, with RevokedAtHeadHash the head
// at that length) and from roster version RosterVersion on (0 when no roster existed at revocation).
//
// It is signed by exactly one of:
//   - another key of the same user's chain, which may be of any type, a session key included, proven by the
//     envelope's chain proof. Revoking only removes trust, so a key may not revoke itself. This is the self path.
//   - a Passkey of an administrator of the roster at version max(RosterVersion, 1). For RosterVersion 0 the
//     genesis administrators sign, since no roster version exists before the genesis. This is the admin path. The
//     signed position must still be checked against the user's chain proof, which the envelope must carry.
//
// IssuedAt is the time of signature. A session key delegation is checked at this time, and no other clock is read.
type KeyRevocation struct {
	Type              string    `json:"type"`
	UserID            string    `json:"userId"`
	KeyID             string    `json:"keyId"`
	RevokedAtChainSeq uint64    `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string    `json:"revokedAtHeadHash"`
	RosterVersion     uint64    `json:"rosterVersion"`
	IssuedAt          Timestamp `json:"issuedAt"`
}

// LegacyRevocation is a revocation stored before signed revocation documents existed. It is unsigned, so the verifier
// cannot check its position. It counts as roster version 0 (the most restrictive, since it refuses every roster
// signature by the key), and its chain position is used as given. Positions of revocations made before signed
// documents existed are therefore as the server stored them. This is the one residual trust in stored data, and it
// shrinks as those keys are re-revoked with a signed document.
type LegacyRevocation struct {
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string `json:"revokedAtHeadHash"`
}

// Legacy returns the unsigned revocation of keyID at chainSeq with head headHash, for ResolveRoster.
func Legacy(keyID string, chainSeq uint64, headHash string) LegacyRevocation {
	return LegacyRevocation{KeyID: keyID, RevokedAtChainSeq: chainSeq, RevokedAtHeadHash: headHash}
}

func (l LegacyRevocation) validate() error {
	if !keyIDPattern.MatchString(l.KeyID) {
		return fail(CodeDocumentInvalid, "legacy revocation keyId is not a key ID")
	}
	if l.RevokedAtChainSeq < 1 || !isHash32(l.RevokedAtHeadHash) {
		return fail(CodeDocumentInvalid, "legacy revocation of %s needs a chain position and a head hash", l.KeyID)
	}
	return nil
}

// isHash32 reports whether s is a base64url SHA-256 hash.
func isHash32(s string) bool {
	raw, err := DecodeBase64URL(s)
	return err == nil && len(raw) == sha256.Size
}

// RejectedRevocation is a revocation document that did not verify. It is not counted, and it does not fail the roster,
// so a forged document cannot hold a roster back. Index is the position in the revocations argument of ResolveRoster.
type RejectedRevocation struct {
	Index  int
	Code   string
	Detail string
}

// RevocationSet is the result of ResolveRoster: the positions of every valid revocation document and every legacy
// entry. Each key keeps the minimum position over all of them, so adding a valid document can only lower a position.
// Position lookups go through ChainRevoked and RosterRevokedAt, which return copies.
type RevocationSet struct {
	chain    map[string]RevokedKey
	roster   map[string]uint64
	rejected []RejectedRevocation
}

// ChainRevoked returns the chain-position revocations (for replaying chain proofs), one minimum per key.
func (s RevocationSet) ChainRevoked() map[string]RevokedKey {
	if s.chain == nil {
		return map[string]RevokedKey{}
	}
	return maps.Clone(s.chain)
}

// RosterRevokedAt returns the roster-version revocations (keyId to the version current at revocation), one minimum
// per key. The value 0 means revoked before any roster version.
func (s RevocationSet) RosterRevokedAt() map[string]uint64 {
	if s.roster == nil {
		return map[string]uint64{}
	}
	return maps.Clone(s.roster)
}

// Rejected lists the revocation documents that did not verify, in their input order.
func (s RevocationSet) Rejected() []RejectedRevocation { return slices.Clone(s.rejected) }

// addChain keeps the lower chain position: the smaller ChainSeq, then the smaller head for a tie.
func (s *RevocationSet) addChain(keyID string, pos RevokedKey) {
	cur, ok := s.chain[keyID]
	if !ok || pos.ChainSeq < cur.ChainSeq || (pos.ChainSeq == cur.ChainSeq && pos.HeadHash < cur.HeadHash) {
		s.chain[keyID] = pos
	}
}

// addRoster keeps the lower roster version.
func (s *RevocationSet) addRoster(keyID string, version uint64) {
	if cur, ok := s.roster[keyID]; !ok || version < cur {
		s.roster[keyID] = version
	}
}

func (s *RevocationSet) addDocument(doc KeyRevocation) {
	s.addChain(doc.KeyID, RevokedKey{ChainSeq: doc.RevokedAtChainSeq, HeadHash: doc.RevokedAtHeadHash})
	s.addRoster(doc.KeyID, doc.RosterVersion)
}

func (s *RevocationSet) reject(index int, err error) {
	code := CodeOf(err)
	if code == "" {
		code = CodeRevocationInvalid
	}
	s.rejected = append(s.rejected, RejectedRevocation{Index: index, Code: code, Detail: err.Error()})
}

// parseKeyRevocation decodes a revocation payload strictly and checks its fields. It does not check any signature.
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

// userChainProof returns the one chain proof of userID in env. A revocation needs exactly one, since that proof is
// what its position is checked against.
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

// verifyRevocation checks one revocation against admins, the administrators of the roster version that applies
// (max(RosterVersion, 1)): the signature, the signer rules, the position, and that the key does not revoke itself.
func (v Verifier) verifyRevocation(env Envelope, admins []SignerChain) (KeyRevocation, error) {
	doc, err := parseKeyRevocation(env)
	if err != nil {
		return KeyRevocation{}, err
	}
	if len(env.Signatures) != 1 {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "a revocation carries exactly one signature, got %d", len(env.Signatures))
	}
	// The signed issuedAt is the time of signature: a session key delegation is checked at it.
	_, signers, err := v.verifySignersWith(env, admins, nil, nil, doc.IssuedAt.Time, signerOptions{})
	if err != nil {
		return KeyRevocation{}, err
	}
	signer := signers[0]
	if signer.ID == doc.KeyID {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "key %s cannot revoke itself", doc.KeyID)
	}
	links, err := userChainProof(env, doc.UserID)
	if err != nil {
		return KeyRevocation{}, err
	}
	owner, err := v.replayState(doc.UserID, links, nil, true)
	if err != nil {
		return KeyRevocation{}, err
	}
	if err := v.checkRevocationPosition(doc, links); err != nil {
		return KeyRevocation{}, err
	}
	if owner.ownsSigner(signer) {
		return doc, nil
	}
	if signer.Type != KeyTypeWebAuthn {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "a revocation of another user's key needs an administrator's Passkey")
	}
	return doc, nil
}

// VerifyKeyRevocation verifies one revocation document for acceptance, against roster, the administrator roster
// at version max(RosterVersion, 1). Connect, hsulabd and Portal call it when a document arrives. A document for another
// roster version is refused, because its signer rules depend on that version's administrators.
func (v Verifier) VerifyKeyRevocation(env Envelope, roster RosterState) (KeyRevocation, error) {
	doc, err := parseKeyRevocation(env)
	if err != nil {
		return KeyRevocation{}, err
	}
	want := max(doc.RosterVersion, 1)
	if roster.Version != want {
		return KeyRevocation{}, fail(CodeRevocationInvalid, "revocation names roster version %d, the state is version %d", doc.RosterVersion, roster.Version)
	}
	return v.verifyRevocation(env, roster.Admins)
}
