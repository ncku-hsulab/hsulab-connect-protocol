package policy

import (
	"slices"
	"time"
)

// TypeAdminRoster is the `type` of a hsulab.admin-roster/1 document: the signed, hash-chained list of lab
// administrators. Machines anchor it in the hash of version 1 (the genesis), which hsulabd carries in its release.
const TypeAdminRoster = "hsulab.admin-roster/1"

// MaxRosterAdmins bounds the administrators named by one roster version.
const MaxRosterAdmins = 64

// AdminRoster is hsulab.admin-roster/1. Version 1 is the genesis and has no prevHash. Every later version names the
// hash of the previous envelope's payload (RosterHash) and is signed by an administrator of that previous version.
// Admins is sorted by userId, unique, and each entry is a pinned user chain (SignerChain). Automation accounts are
// excluded by Portal before a version is signed; this package does not know about them.
type AdminRoster struct {
	Type     string        `json:"type"`
	Version  uint64        `json:"version"`
	PrevHash string        `json:"prevHash"`
	Admins   []SignerChain `json:"admins"`
	IssuedAt Timestamp     `json:"issuedAt"`
}

// RosterState is the verifier's view of an accepted roster: the version, the hash of its payload (the value the next
// version must name as prevHash), its administrators and its issuedAt (a later version may not be dated before it).
type RosterState struct {
	Version  uint64
	Hash     string
	Admins   []SignerChain
	IssuedAt Timestamp
}

// IsAdmin reports whether the chain of userID rooted at rootKeyID is an administrator in this roster version.
func (s RosterState) IsAdmin(userID, rootKeyID string) bool {
	return rootPinned(s.Admins, userID, rootKeyID)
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
// canonical payload bytes too, which is what the hash and the signatures cover.
func parseAdminRoster(env Envelope) (AdminRoster, []byte, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return AdminRoster{}, nil, err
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

// Roster verification is time-independent. A verifier replays the whole chain from the pinned genesis, at whatever
// clock it has, and gets the same answer at any later time. The rules that make this so:
//
//   - Signers are Passkeys only. A session key and a device key are refused, so no session-key window or expiry
//     applies to a roster change. A chain proof that carries a session-key delegation is refused for the same reason.
//     Admin changes are rare, and one Passkey tap is the cost of a change.
//   - The only clock check is that issuedAt is not more than MaxClockSkew ahead of the verifier's clock. Replaying
//     later only loosens it. The issuedAt of a version is signed by the admins, but it is only compared with the
//     previous version's issuedAt, never with a window.
//   - Revocation is positional by roster version (rosterRevokedAt), not by wall clock. A verifier replaying from the
//     genesis cannot know when a version was signed, but it knows which version was current when a key was revoked.
//     The hash chain fixes the order of the versions, so "signed by k at version v" is known exactly. A signature by k
//     counts only when v <= rosterRevokedAt[k]. A key revoked at version 0 cannot sign the genesis. A key revoked
//     at version n can still have signed versions up to n, so an old change stays valid after the key is revoked,
//     and a lost device stops signing from the next version on.
//   - Chain proofs inside the envelope still replay with the chain-position revocations (chainRevoked), which are
//     about device links and forks, not about roster versions.

// checkRosterSigners verifies env's signatures against pins (the previous version's administrators, or the genesis's
// own list) and applies the roster's signer rules: a Passkey for every signature, no session delegation, and the
// positional revocation of rosterRevokedAt. The issuedAt upper bound is checked before any signature.
func (v Verifier) checkRosterSigners(env Envelope, pins []SignerChain, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64, doc AdminRoster, now time.Time) error {
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return fail(CodeIssuedInFuture, "roster issuedAt is ahead of the clock")
	}
	for _, proof := range env.Chains {
		if proof.Delegation != nil {
			return fail(CodeRosterSignerWeak, "an admin roster change carries no session-key delegation")
		}
	}
	// The blanket revoked-signer check is replaced by the positional rule below. The proofs still replay with chainRevoked.
	_, signers, err := v.verifySignersWith(env, pins, chainRevoked, nil, now, signerOptions{positionalRevocation: true})
	if err != nil {
		return err
	}
	for _, k := range signers {
		if k.Type != KeyTypeWebAuthn {
			return fail(CodeRosterSignerWeak, "admin roster changes need a Passkey; key %s is refused", k.ID)
		}
		at, revoked := rosterRevokedAt[k.ID]
		if _, chainRevokedKey := chainRevoked[k.ID]; chainRevokedKey && !revoked {
			// A revoked key with no roster position fails closed: as if revoked before any roster existed.
			at, revoked = 0, true
		}
		if revoked && doc.Version > at {
			return fail(CodeSignerRevoked, "signing key %s was revoked at roster version %d and signed version %d", k.ID, at, doc.Version)
		}
	}
	return nil
}

// AcceptGenesisRoster verifies version 1 of the administrator roster. Its payload hash must equal pinnedHash, the
// value the machine or client carries from its release. The genesis is signed by one of the administrators it lists,
// so the signers are checked against its own Admins. It returns the state that the next version is checked against.
// chainRevoked is the chain-position revocation of device keys (for proofs); rosterRevokedAt is the roster-version
// revocation of signing keys (see the rules above).
func (v Verifier) AcceptGenesisRoster(env Envelope, pinnedHash string, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64, now time.Time) (RosterState, error) {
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
	if err := v.checkRosterSigners(env, doc.Admins, chainRevoked, rosterRevokedAt, doc, now); err != nil {
		return RosterState{}, err
	}
	return RosterState{Version: 1, Hash: pinnedHash, Admins: slices.Clone(doc.Admins), IssuedAt: doc.IssuedAt}, nil
}

// AcceptRoster checks the next roster version after state. The version must be state.Version+1 (a repeat or an
// earlier version is a rollback, a gap is refused), prevHash must be state.Hash, and issuedAt must not be earlier
// than state's. The envelope must be signed by an administrator of state, under the signer rules of checkRosterSigners.
// The version then becomes the new state.
func (v Verifier) AcceptRoster(state RosterState, env Envelope, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64, now time.Time) (RosterState, error) {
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
	if err := v.checkRosterSigners(env, state.Admins, chainRevoked, rosterRevokedAt, doc, now); err != nil {
		return RosterState{}, err
	}
	return RosterState{Version: doc.Version, Hash: HashBase64URL(raw), Admins: slices.Clone(doc.Admins), IssuedAt: doc.IssuedAt}, nil
}

// VerifyRosterChain replays a run of roster envelopes from the pinned genesis hash. envs[0] is the genesis and each
// later envelope is accepted in order by AcceptRoster. It returns the state of the last version, or the first error.
// See AcceptGenesisRoster for chainRevoked and rosterRevokedAt.
func (v Verifier) VerifyRosterChain(pinnedGenesisHash string, envs []Envelope, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64, now time.Time) (RosterState, error) {
	if len(envs) == 0 {
		return RosterState{}, fail(CodeDocumentInvalid, "roster chain is empty")
	}
	state, err := v.AcceptGenesisRoster(envs[0], pinnedGenesisHash, chainRevoked, rosterRevokedAt, now)
	if err != nil {
		return RosterState{}, err
	}
	for _, env := range envs[1:] {
		if state, err = v.AcceptRoster(state, env, chainRevoked, rosterRevokedAt, now); err != nil {
			return RosterState{}, err
		}
	}
	return state, nil
}
