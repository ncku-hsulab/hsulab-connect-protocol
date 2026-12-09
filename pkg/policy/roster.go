package policy

import (
	"slices"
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

// Roster verification reads no clock. The result of replaying a roster and its revocations does not depend on when
// the replay runs. Connect checks freshness when a document is submitted, so a verifier never has to. The rules:
//
//   - Signers are Passkeys only. A session key or a device key is refused, and a chain proof with a session-key
//     delegation is refused too, so no session window or expiry applies to a roster change.
//   - Versions are ordered by the hash chain: version n+1 names the hash of version n, and must be exactly n+1.
//     issuedAt may not be earlier than the previous version's. It is never compared with a clock.
//   - Revocation is positional by roster version. A verifier replaying from the genesis cannot know when a version was
//     signed, but it knows which version was current when a key was revoked, and the hash chain fixes the order of the
//     versions. So "signed by k at version v" is known exactly, and a signature by k counts iff v <= rosterRevokedAt[k].
//     A key revoked at version 0 cannot sign the genesis.
//   - Positions come only from signed revocation documents (VerifyKeyRevocation) and from legacy entries. A position is
//     never taken from a server's word. Forged or mis-signed documents are reported and not counted.
//   - Replay is staged. A revocation with roster version r is checked against the administrators of version max(r,1),
//     and it affects only versions after r. So a revocation is validated after the state it depends on, and the
//     revocations that affect version v are all known when v is verified. Adding documents can only lower positions.
//   - Chain proofs inside a roster envelope still replay with the chain-position revocations (chainRevoked). A key
//     revoked in the chain with no roster position fails closed, as if revoked at version 0.

// checkRosterSigners verifies env's signatures against pins (the previous version's administrators, or the genesis's
// own list) and applies the roster's signer rules: a Passkey for every signature, no session delegation, and the
// positional revocation of rosterRevokedAt. The verifier reads no clock: issuedAt only orders versions.
func (v Verifier) checkRosterSigners(env Envelope, pins []SignerChain, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64, doc AdminRoster) error {
	for _, proof := range env.Chains {
		if proof.Delegation != nil {
			return fail(CodeRosterSignerWeak, "an admin roster change carries no session-key delegation")
		}
	}
	// The blanket revoked-signer check is replaced by the positional rule below. The proofs still replay with chainRevoked.
	// No delegation is present, so the time argument is not read; the roster's issuedAt is passed as the signing time.
	_, signers, err := v.verifySignersWith(env, pins, chainRevoked, nil, doc.IssuedAt.Time, signerOptions{positionalRevocation: true})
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
// chainRevoked and rosterRevokedAt are the positions known so far (see ResolveRoster, which is the usual entry point).
func (v Verifier) AcceptGenesisRoster(env Envelope, pinnedHash string, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64) (RosterState, error) {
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
	if err := v.checkRosterSigners(env, doc.Admins, chainRevoked, rosterRevokedAt, doc); err != nil {
		return RosterState{}, err
	}
	return RosterState{Version: 1, Hash: pinnedHash, Admins: slices.Clone(doc.Admins), IssuedAt: doc.IssuedAt}, nil
}

// AcceptRoster checks the next roster version after state. The version must be state.Version+1 (a repeat or an
// earlier version is a rollback, a gap is refused), prevHash must be state.Hash, and issuedAt must not be earlier
// than state's. The envelope must be signed by an administrator of state, under the signer rules of checkRosterSigners.
// The version then becomes the new state.
func (v Verifier) AcceptRoster(state RosterState, env Envelope, chainRevoked map[string]RevokedKey, rosterRevokedAt map[string]uint64) (RosterState, error) {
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
	if err := v.checkRosterSigners(env, state.Admins, chainRevoked, rosterRevokedAt, doc); err != nil {
		return RosterState{}, err
	}
	return RosterState{Version: doc.Version, Hash: HashBase64URL(raw), Admins: slices.Clone(doc.Admins), IssuedAt: doc.IssuedAt}, nil
}

// ResolveRoster replays the roster and its revocations in one pass. It is the single entry point a verifier needs.
//
//   - versions[0] is the genesis, checked against pinnedGenesisHash. versions[n] is version n+1.
//   - revocations are hsulab.key-revocation/1 envelopes, in any order. A document that does not verify is reported
//     in the result's Rejected list and not counted. It never fails the roster.
//   - legacy holds unsigned revocations, each counted as roster version 0 with its position as given. Their shape is
//     checked; an invalid one fails the call.
//
// It returns the state of the last version and the positions. An error means a roster version failed. The state is
// then empty, and the returned set is partial and must not be used.
//
// Stages: revocations with roster version r are merged once version r's administrators are known (the genesis
// administrators for r = 0 and r = 1), before version r+1 is verified. Revocations that name a version beyond the
// chain are rejected, since no administrators exist for them.
func (v Verifier) ResolveRoster(pinnedGenesisHash string, versions, revocations []Envelope, legacy []LegacyRevocation) (RosterState, RevocationSet, error) {
	set := RevocationSet{chain: map[string]RevokedKey{}, roster: map[string]uint64{}}
	if len(versions) == 0 {
		return RosterState{}, set, fail(CodeDocumentInvalid, "roster chain is empty")
	}
	genesis, raw, err := parseAdminRoster(versions[0])
	if err != nil {
		return RosterState{}, set, err
	}
	if HashBase64URL(raw) != pinnedGenesisHash {
		return RosterState{}, set, fail(CodeRosterPinMismatch, "genesis roster hash does not match the pinned hash")
	}
	if genesis.Version != 1 {
		return RosterState{}, set, fail(CodeDocumentInvalid, "the genesis roster is version %d, want 1", genesis.Version)
	}
	for _, l := range legacy {
		if err := l.validate(); err != nil {
			return RosterState{}, set, err
		}
		set.addChain(l.KeyID, RevokedKey{ChainSeq: l.RevokedAtChainSeq, HeadHash: l.RevokedAtHeadHash})
		set.addRoster(l.KeyID, 0)
	}

	byVersion := map[uint64][]int{}
	for i, env := range revocations {
		doc, err := parseKeyRevocation(env)
		if err != nil {
			set.reject(i, err)
			continue
		}
		byVersion[doc.RosterVersion] = append(byVersion[doc.RosterVersion], i)
	}
	n := uint64(len(versions))
	for r, indexes := range byVersion {
		if r > n {
			for _, i := range indexes {
				set.reject(i, fail(CodeRevocationInvalid, "revocation names roster version %d, the chain has %d", r, n))
			}
		}
	}
	// merge verifies the revocations of roster version r against admins and merges the valid ones.
	merge := func(r uint64, admins []SignerChain) {
		for _, i := range byVersion[r] {
			doc, err := v.verifyRevocation(revocations[i], admins)
			if err != nil {
				set.reject(i, err)
				continue
			}
			set.addDocument(doc)
		}
	}

	merge(0, genesis.Admins)
	state, err := v.AcceptGenesisRoster(versions[0], pinnedGenesisHash, set.chain, set.roster)
	if err != nil {
		return RosterState{}, set, err
	}
	for k := uint64(1); ; k++ {
		merge(k, state.Admins)
		if k == n {
			break
		}
		if state, err = v.AcceptRoster(state, versions[k], set.chain, set.roster); err != nil {
			return RosterState{}, set, err
		}
	}
	slices.SortFunc(set.rejected, func(a, b RejectedRevocation) int { return a.Index - b.Index })
	return state, set, nil
}
