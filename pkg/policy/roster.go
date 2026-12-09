package policy

import (
	"bytes"
	"encoding/json"
	"slices"
)

// TypeAdminRoster is the `type` of a hsulab.admin-roster/1 document: the signed, hash-chained list of lab
// administrators and of the keys they have revoked. Machines anchor it in the hash of version 1 (the genesis), which
// hsulabd carries in its release. The roster is self-contained: replaying it needs its envelopes and the pinned genesis
// hash, and nothing else.
const TypeAdminRoster = "hsulab.admin-roster/1"

// MaxRosterAdmins bounds the administrators named by one roster version.
const MaxRosterAdmins = 64

// MaxRevokedSigners bounds the revoked-signer entries of one roster version.
const MaxRevokedSigners = 256

// RevokedSigner is one entry of AdminRoster.RevokedSigners. From the version after the one that lists it, the key KeyID
// of userID may not sign a roster version. Its chain position (RevokedAtChainSeq, the chain length, and
// RevokedAtHeadHash, the head at that length) is what a chain proof is replayed with. A position is checked against a
// proof whenever the envelope carries one that reaches it (see checkRevokedSignerPositions).
type RevokedSigner struct {
	UserID            string `json:"userId"`
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string `json:"revokedAtHeadHash"`
}

// AdminRoster is hsulab.admin-roster/1. Version 1 is the genesis and has no prevHash. Every later version names the
// hash of the previous envelope's payload (RosterHash) and is signed by an administrator of that previous version.
// Admins is sorted by userId, unique, and each entry is a pinned user chain (SignerChain).
//
// RevokedSigners is required and may be empty. It is cumulative: a version must contain every entry of the version
// before it, identical in every field, and it may add entries. The genesis has none. Automation accounts are excluded
// by Portal before a version is signed; this package does not know about them.
type AdminRoster struct {
	Type           string          `json:"type"`
	Version        uint64          `json:"version"`
	PrevHash       string          `json:"prevHash"`
	Admins         []SignerChain   `json:"admins"`
	RevokedSigners []RevokedSigner `json:"revokedSigners"`
	IssuedAt       Timestamp       `json:"issuedAt"`
}

// RosterState is the verifier's view of an accepted roster: the version, the hash of its payload (the value the next
// version must name as prevHash), its administrators, its revoked signers and its issuedAt (a later version may not be
// dated before it).
type RosterState struct {
	Version        uint64
	Hash           string
	Admins         []SignerChain
	RevokedSigners []RevokedSigner
	IssuedAt       Timestamp
}

// IsAdmin reports whether the chain of userID rooted at rootKeyID is an administrator in this roster version.
func (s RosterState) IsAdmin(userID, rootKeyID string) bool {
	return rootPinned(s.Admins, userID, rootKeyID)
}

func (s RevokedSigner) validate() error {
	if !uuidPattern.MatchString(s.UserID) {
		return fail(CodeDocumentInvalid, "revoked signer userId is not a UUID")
	}
	if !keyIDPattern.MatchString(s.KeyID) {
		return fail(CodeDocumentInvalid, "revoked signer keyId is not a key ID")
	}
	if s.RevokedAtChainSeq < 1 || !isHash32(s.RevokedAtHeadHash) {
		return fail(CodeDocumentInvalid, "revoked signer %s needs a chain position of at least 1 and a head hash", s.KeyID)
	}
	return nil
}

// Validate checks the structure of a roster document, independent of signatures.
func (r AdminRoster) Validate() error {
	if r.Version < 1 {
		return fail(CodeDocumentInvalid, "roster version must be at least 1")
	}
	if r.Version == 1 && r.PrevHash != "" {
		return fail(CodeDocumentInvalid, "the genesis roster has no prevHash")
	}
	if r.Version > 1 && r.PrevHash == "" {
		return fail(CodeDocumentInvalid, "roster version %d needs a prevHash", r.Version)
	}
	if r.IssuedAt.IsZero() {
		return fail(CodeDocumentInvalid, "roster issuedAt is required")
	}
	if len(r.Admins) == 0 || len(r.Admins) > MaxRosterAdmins {
		return fail(CodeDocumentInvalid, "roster admins must hold 1 to %d entries", MaxRosterAdmins)
	}
	for i, a := range r.Admins {
		if err := a.Validate(); err != nil {
			return err
		}
		if i > 0 && a.UserID <= r.Admins[i-1].UserID {
			return fail(CodeDocumentInvalid, "roster admins must be sorted by userId and unique")
		}
	}
	if len(r.RevokedSigners) > MaxRevokedSigners {
		return fail(CodeDocumentInvalid, "roster revokedSigners holds more than %d entries", MaxRevokedSigners)
	}
	for i, s := range r.RevokedSigners {
		if err := s.validate(); err != nil {
			return err
		}
		if i > 0 && s.KeyID <= r.RevokedSigners[i-1].KeyID {
			return fail(CodeDocumentInvalid, "roster revokedSigners must be sorted by keyId and unique")
		}
	}
	return nil
}

// RosterHash returns the hash of a roster envelope's payload: base64url(SHA-256) of the bytes every signature
// covers, the same scheme as LinkHeadHash. A later version names it as prevHash, and a verifier pins it for version 1.
func RosterHash(env Envelope) (string, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return "", err
	}
	return HashBase64URL(raw), nil
}

// parseAdminRoster decodes a roster envelope's payload strictly and validates its structure. It returns the
// canonical payload bytes too, which is what the hash and the signatures cover. revokedSigners must be present, even
// when empty: a missing field is refused rather than read as "no revocations".
func parseAdminRoster(env Envelope) (AdminRoster, []byte, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return AdminRoster{}, nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return AdminRoster{}, nil, fail(CodeDocumentInvalid, "admin roster is not an object: %v", err)
	}
	if rs, ok := fields["revokedSigners"]; !ok || bytes.Equal(bytes.TrimSpace(rs), []byte("null")) {
		return AdminRoster{}, nil, fail(CodeDocumentInvalid, "admin roster revokedSigners is required (it may be empty)")
	}
	var doc AdminRoster
	if err := decodeStrict(raw, &doc); err != nil {
		return AdminRoster{}, nil, fail(CodeDocumentInvalid, "admin roster: %v", err)
	}
	if doc.Type != TypeAdminRoster {
		return AdminRoster{}, nil, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if err := doc.Validate(); err != nil {
		return AdminRoster{}, nil, err
	}
	return doc, raw, nil
}

// The roster rules. Replay reads no clock and no input other than the pinned genesis hash and the envelopes.
//
//   - Signers are Passkeys only. A device key, a session key, or a chain proof with a session-key delegation is refused,
//     so no session window or expiry applies to a roster change.
//   - Versions are ordered by the hash chain: version n+1 names the hash of version n and must be exactly n+1. Its
//     issuedAt may not be earlier than the previous version's. It is never compared with a clock.
//   - A version may not be signed by any key listed in the previous version's revokedSigners, whatever the position.
//     Entries apply from the next version on, so a signature made before a revocation still counts for the version it
//     signed. This keeps a chain replayable from genesis after any later revocation.
//   - revokedSigners is cumulative: an entry of the previous version must appear unchanged in the next one. Entries
//     are never removed or edited.
//   - Chain proofs in a roster envelope replay with the previous version's revokedSigners as their chain-position
//     revocations. A link signed by a revoked key at or after its position is refused. A position in the envelope that
//     a proof reaches (the proof has at least that many links for that user) must have the signed head hash.
//     Entries that no proof in the envelope reaches are attested by the administrators who sign the version. Later
//     versions check them when a proof reaches them.
//
// Revocations of the device-access kind (hsulab.key-revocation/1) are not roster input; see revocation.go.

// revokedKeys returns the previous version's revoked signers in the form replayState takes.
func revokedKeys(entries []RevokedSigner) map[string]RevokedKey {
	out := make(map[string]RevokedKey, len(entries))
	for _, e := range entries {
		out[e.KeyID] = RevokedKey{ChainSeq: e.RevokedAtChainSeq, HeadHash: e.RevokedAtHeadHash}
	}
	return out
}

// checkRevokedSignersCumulative refuses a version that drops or changes an entry of the version before it.
func checkRevokedSignersCumulative(prev, next []RevokedSigner) error {
	for _, p := range prev {
		i := slices.IndexFunc(next, func(n RevokedSigner) bool { return n.KeyID == p.KeyID })
		if i < 0 {
			return fail(CodeDocumentInvalid, "roster dropped the revokedSigners entry for key %s", p.KeyID)
		}
		if next[i] != p {
			return fail(CodeDocumentInvalid, "roster changed the revokedSigners entry for key %s", p.KeyID)
		}
	}
	return nil
}

// checkRevokedSignerPositions checks each entry's position against every chain proof in env that reaches it: the
// proof's user must match, and the proof must have at least RevokedAtChainSeq links. The head of its prefix at that
// length must equal RevokedAtHeadHash. A proof that does not reach a position says nothing about it.
func (v Verifier) checkRevokedSignerPositions(env Envelope, entries []RevokedSigner) error {
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 {
			continue
		}
		owner, err := chainUserID(proof.Links)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.UserID != owner || uint64(len(proof.Links)) < e.RevokedAtChainSeq {
				continue
			}
			prefix, err := v.replayState(owner, proof.Links[:e.RevokedAtChainSeq], nil, true)
			if err != nil {
				return fail(CodeRevocationPosition, "chain proof for the revoked key %s does not replay to its position: %v", e.KeyID, err)
			}
			if prefix.HeadHash != e.RevokedAtHeadHash {
				return fail(CodeRevocationPosition, "head at chain position %d for the revoked key %s is not the one listed", e.RevokedAtChainSeq, e.KeyID)
			}
		}
	}
	return nil
}

// checkRosterSigners verifies env's signatures against pins (the previous version's administrators, or the genesis's
// own list), and applies the roster signer rules: a Passkey for every signature, no session delegation, and no
// signature by a key the previous version revoked. The chain proofs replay with the previous version's revocations.
// It reads no clock; issuedAt is passed only as the signing time, which matters for session delegations, and those are
// refused.
func (v Verifier) checkRosterSigners(env Envelope, pins []SignerChain, prev []RevokedSigner, doc AdminRoster) error {
	for _, proof := range env.Chains {
		if proof.Delegation != nil {
			return fail(CodeRosterSignerWeak, "an admin roster change carries no session-key delegation")
		}
	}
	_, signers, err := v.verifySigners(env, pins, revokedKeys(prev), nil, doc.IssuedAt.Time)
	if err != nil {
		return err
	}
	for _, k := range signers {
		if k.Type != KeyTypeWebAuthn {
			return fail(CodeRosterSignerWeak, "admin roster changes need a Passkey; key %s is refused", k.ID)
		}
	}
	return nil
}

// AcceptGenesisRoster verifies version 1 of the administrator roster. Its payload hash must equal pinnedHash, the
// value the machine or client carries from its release. The genesis is signed by one of the administrators it lists,
// so the signers are checked against its own Admins. Its revokedSigners must be empty: nothing is revoked before the
// first version.
func (v Verifier) AcceptGenesisRoster(env Envelope, pinnedHash string) (RosterState, error) {
	doc, raw, err := parseAdminRoster(env)
	if err != nil {
		return RosterState{}, err
	}
	if HashBase64URL(raw) != pinnedHash {
		return RosterState{}, fail(CodeRosterPinMismatch, "genesis roster hash does not match the pinned hash")
	}
	if doc.Version != 1 {
		return RosterState{}, fail(CodeDocumentInvalid, "the genesis roster is version %d, want 1", doc.Version)
	}
	if len(doc.RevokedSigners) != 0 {
		return RosterState{}, fail(CodeDocumentInvalid, "the genesis roster revokes no signer; revokedSigners must be empty")
	}
	if err := v.checkRosterSigners(env, doc.Admins, nil, doc); err != nil {
		return RosterState{}, err
	}
	return RosterState{Version: 1, Hash: pinnedHash, Admins: slices.Clone(doc.Admins), IssuedAt: doc.IssuedAt}, nil
}

// AcceptRoster checks the next roster version after state. The version must be state.Version+1 (a repeat or an
// earlier version is a rollback, a gap is refused), prevHash must be state.Hash, and issuedAt must not be earlier than
// state's. revokedSigners must contain every entry of state, unchanged. The envelope must be signed by an administrator
// of state under the signer rules of checkRosterSigners, and its proofs must agree with the positions it lists.
func (v Verifier) AcceptRoster(state RosterState, env Envelope) (RosterState, error) {
	if state.Version == 0 {
		return RosterState{}, fail(CodeDocumentInvalid, "no genesis roster accepted; use AcceptGenesisRoster")
	}
	doc, raw, err := parseAdminRoster(env)
	if err != nil {
		return RosterState{}, err
	}
	if doc.Version <= state.Version {
		return RosterState{}, fail(CodePolicyRollback, "roster version %d is not after %d", doc.Version, state.Version)
	}
	if doc.Version != state.Version+1 {
		return RosterState{}, fail(CodePolicyVersionGap, "roster version %d after %d", doc.Version, state.Version)
	}
	if doc.PrevHash != state.Hash {
		return RosterState{}, fail(CodePolicyPrevHashMismatch, "roster prevHash does not match the previous version")
	}
	if doc.IssuedAt.Before(state.IssuedAt.Time) {
		return RosterState{}, fail(CodeIssuedBeforePrevious, "roster issuedAt is before the previous version")
	}
	if err := checkRevokedSignersCumulative(state.RevokedSigners, doc.RevokedSigners); err != nil {
		return RosterState{}, err
	}
	if err := v.checkRosterSigners(env, state.Admins, state.RevokedSigners, doc); err != nil {
		return RosterState{}, err
	}
	if err := v.checkRevokedSignerPositions(env, doc.RevokedSigners); err != nil {
		return RosterState{}, err
	}
	return RosterState{
		Version:        doc.Version,
		Hash:           HashBase64URL(raw),
		Admins:         slices.Clone(doc.Admins),
		RevokedSigners: slices.Clone(doc.RevokedSigners),
		IssuedAt:       doc.IssuedAt,
	}, nil
}

// ResolveRoster replays the whole roster from its pinned genesis and returns the state of the last version. It is the
// single entry point a verifier needs for the roster: its inputs are the pinned hash and the envelopes, nothing else.
// versions[0] is the genesis, and versions[n] is version n+1. An error names the first version that fails, and then
// the state is empty.
func (v Verifier) ResolveRoster(pinnedGenesisHash string, versions []Envelope) (RosterState, error) {
	if len(versions) == 0 {
		return RosterState{}, fail(CodeDocumentInvalid, "roster chain is empty")
	}
	state, err := v.AcceptGenesisRoster(versions[0], pinnedGenesisHash)
	if err != nil {
		return RosterState{}, err
	}
	for _, env := range versions[1:] {
		if state, err = v.AcceptRoster(state, env); err != nil {
			return RosterState{}, err
		}
	}
	return state, nil
}
