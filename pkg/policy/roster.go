package policy

import (
	"bytes"
	"encoding/json"
	"slices"
)

// TypeAdminRoster is the `type` of a hsulab.admin-roster/1 document: the signed, hash-chained list of lab
// administrators and of the keys they have revoked. Each verifier trusts the roster on first use: it records the hash of
// version 1 (the genesis) the first time it accepts a chain (TrustFirstRoster), and afterwards accepts only chains that
// extend that same genesis. No release carries the genesis hash. The roster is self-contained: replaying it needs its
// envelopes and the genesis hash the verifier recorded, and nothing else.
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
// hash of the previous envelope's payload (RosterHash) and is signed by one distinct administrator of that previous
// version (RequiredRosterSigners).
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

// The roster rules. Replay reads no clock and no input other than the genesis hash the verifier recorded and the
// envelopes.
//
//   - Signers are Passkeys only. A device key, a session key, or a chain proof with a session-key delegation is refused,
//     so no session window or expiry applies to a roster change.
//   - One distinct administrator of the previous version signs each version after the genesis, whatever the number of
//     administrators (RequiredRosterSigners is always 1). Signatures by keys that are not administrators, or that the
//     previous version revokes, are refused even when another administrator also signs.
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
//   - A NEW entry (one the previous version does not list) must be reached by such a proof, or it is refused
//     (checkRevokedSignerPositions). An entry the previous version already lists is checked again whenever a proof
//     reaches it. Nothing is accepted on an administrator's word alone.
//   - Every administrator the version lists must be signable: the envelope carries a chain proof of that user, rooted at
//     the administrator's chainRootKeyId, whose root is a Passkey (checkAdminsSignable). A roster cannot freeze on an
//     administrator that no one can sign for.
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

// RequiredRosterSigners is how many distinct administrator users of the previous version must sign the next one. It is
// always 1, whatever the number of administrators: every roster version after version 1 needs exactly one signature
// from an administrator of the version before it (several keys of one user count once). The function takes the
// previous state so that callers keep compiling; the argument is not consulted.
func RequiredRosterSigners(prev RosterState) int {
	return 1
}

// checkRevokedSignerPositions checks the position of every entry against the chain proofs of env. A proof of the
// entry's user that reaches the position (it has at least RevokedAtChainSeq links) must have the signed head at that
// length, with the key a member there. A NEW entry (one that prev does not list) must be reached by such a proof, so
// an entry that no proof reaches is refused and never accepted on an administrator's word alone.
func (v Verifier) checkRevokedSignerPositions(env Envelope, entries, prev []RevokedSigner) error {
	for _, e := range entries {
		reached := false
		for _, proof := range env.Chains {
			if len(proof.Links) == 0 {
				continue
			}
			owner, err := chainUserID(proof.Links)
			if err != nil {
				return err
			}
			if owner != e.UserID || uint64(len(proof.Links)) < e.RevokedAtChainSeq {
				continue
			}
			prefix, err := v.replayState(owner, proof.Links[:e.RevokedAtChainSeq], nil, true)
			if err != nil {
				return fail(CodeRevocationPosition, "chain proof for the revoked key %s does not replay to its position: %v", e.KeyID, err)
			}
			if prefix.HeadHash != e.RevokedAtHeadHash {
				return fail(CodeRevocationPosition, "head at chain position %d for the revoked key %s is not the one listed", e.RevokedAtChainSeq, e.KeyID)
			}
			if !memberAt(prefix, e.KeyID) {
				return fail(CodeRevocationPosition, "key %s is not a member of the chain at position %d", e.KeyID, e.RevokedAtChainSeq)
			}
			reached = true
		}
		if !reached && !slices.ContainsFunc(prev, func(p RevokedSigner) bool { return p.KeyID == e.KeyID }) {
			return fail(CodeRevocationPosition, "a new revokedSigners entry for key %s needs a chain proof that reaches its position", e.KeyID)
		}
	}
	return nil
}

// memberAt reports whether keyID is a signing key or a linked machine key of the chain state c.
func memberAt(c DeviceChain, keyID string) bool {
	_, inKeys := findKey(c.Keys, keyID)
	_, inMachines := findKey(c.Machines, keyID)
	return inKeys || inMachines
}

// chainRoot returns the root of a replayed chain: its first member, which is the Passkey of a passkey-rooted chain or the
// self-signed device key of a device-rooted one. A chain whose implicit passkey root has no following link has no
// member yet, and reports false.
func chainRoot(c DeviceChain) (PinnedKey, bool) {
	if len(c.Keys) == 0 {
		return PinnedKey{}, false
	}
	return c.Keys[0], true
}

// checkAdminsSignable requires every administrator in admins to be signable. env must carry a chain proof of that user
// whose root is the administrator's chainRootKeyId and is a Passkey, since roster changes need Passkeys. The proofs replay
// with the previous version's revocations, as the signers do.
func (v Verifier) checkAdminsSignable(env Envelope, admins []SignerChain, revoked map[string]RevokedKey) error {
	signable := make([]bool, len(admins))
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 {
			continue
		}
		chain, err := v.replayState("", proof.Links, revoked, true)
		if err != nil {
			return err
		}
		root, ok := chainRoot(chain)
		if !ok {
			continue
		}
		for i, a := range admins {
			if a.UserID == chain.UserID && a.RootKeyID == root.ID && root.Type == KeyTypeWebAuthn {
				signable[i] = true
			}
		}
	}
	for i, ok := range signable {
		if !ok {
			return fail(CodeRosterAdminUnsignable, "administrator %s has no chain proof rooted at a Passkey %s", admins[i].UserID, admins[i].RootKeyID)
		}
	}
	return nil
}

// attributeSigners returns the administrator user of each signer. A key counts for exactly one administrator: the one
// whose pinned chain (a chain rooted at that administrator's chainRootKeyId) holds it. Chains rooted anywhere else are
// ignored, so the order of the proofs in an envelope never changes the result. A key that two administrators' chains
// hold is refused.
func attributeSigners(chains []DeviceChain, admins []SignerChain, signers []PinnedKey) ([]string, error) {
	holders := make([]map[string]bool, len(signers))
	for _, chain := range chains {
		root, ok := chainRoot(chain)
		if !ok || !rootPinned(admins, chain.UserID, root.ID) {
			continue
		}
		for i, k := range signers {
			if !chain.ownsSigner(k) {
				continue
			}
			if holders[i] == nil {
				holders[i] = map[string]bool{}
			}
			holders[i][chain.UserID] = true
		}
	}
	users := make([]string, len(signers))
	for i, set := range holders {
		switch len(set) {
		case 0:
			return nil, fail(CodeSignerNotInPreviousSet, "signer %s belongs to no administrator's chain", signers[i].ID)
		case 1:
			for u := range set {
				users[i] = u
			}
		default:
			return nil, fail(CodeSignerNotInPreviousSet, "signer %s is held by %d administrators' chains", signers[i].ID, len(set))
		}
	}
	return users, nil
}

// signingUsers returns the administrator user of each signer, replaying each proof of env. See attributeSigners.
func (v Verifier) signingUsers(env Envelope, admins []SignerChain, signers []PinnedKey) ([]string, error) {
	chains := make([]DeviceChain, 0, len(env.Chains))
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 {
			continue
		}
		chain, err := v.replayState("", proof.Links, nil, true)
		if err != nil {
			return nil, err
		}
		chains = append(chains, chain)
	}
	return attributeSigners(chains, admins, signers)
}

// checkRosterSigners verifies env's signatures against pins (the previous version's administrators, or the genesis's
// own list) and applies the roster signer rules: a Passkey for every signature, no session delegation, no signature by a
// key the previous version revoked, and at least required distinct administrator users signing. The chain proofs replay
// with the previous version's revocations. It reads no clock; issuedAt is only the signing time for delegations, which
// are refused anyway.
func (v Verifier) checkRosterSigners(env Envelope, pins []SignerChain, prev []RevokedSigner, doc AdminRoster, required int) error {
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
	users, err := v.signingUsers(env, pins, signers)
	if err != nil {
		return err
	}
	distinct := map[string]bool{}
	for _, u := range users {
		distinct[u] = true
	}
	if len(distinct) < required {
		return fail(CodeRosterThreshold, "roster version needs %d distinct administrators signing, got %d", required, len(distinct))
	}
	return nil
}

// AcceptGenesisRoster verifies version 1 of the administrator roster. Its payload hash must equal pinnedHash, the
// genesis hash the verifier recorded when it first trusted the roster (see TrustFirstRoster). The genesis is signed by
// one of the administrators it lists, so the signers are checked against its own Admins. Its revokedSigners must be
// empty: nothing is revoked before the first version.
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
	if err := v.checkAdminsSignable(env, doc.Admins, nil); err != nil {
		return RosterState{}, err
	}
	if err := v.checkRosterSigners(env, doc.Admins, nil, doc, RequiredRosterSigners(RosterState{})); err != nil {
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
	if err := v.checkAdminsSignable(env, doc.Admins, revokedKeys(state.RevokedSigners)); err != nil {
		return RosterState{}, err
	}
	if err := v.checkRosterSigners(env, state.Admins, state.RevokedSigners, doc, RequiredRosterSigners(state)); err != nil {
		return RosterState{}, err
	}
	if err := v.checkRevokedSignerPositions(env, doc.RevokedSigners, state.RevokedSigners); err != nil {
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

// TrustFirstRoster is the trust-on-first-use entry point for a verifier that holds no roster yet. It takes the genesis
// hash from versions[0] itself, so the verifier can record it, and replays the whole chain with ResolveRosterHistory.
// It returns the genesis hash to record and the state of every version. Once a hash is recorded, the verifier uses
// ResolveRoster or ResolveRosterHistory with it instead, so a chain with another genesis is refused. A new genesis is
// accepted only after an explicit local reset of the verifier, which is outside this package. An empty chain, a
// versions[0] that is not a genesis, or a broken link fails with the code of the failing check.
func (v Verifier) TrustFirstRoster(versions []Envelope) (genesisHash string, history []RosterState, err error) {
	if len(versions) == 0 {
		return "", nil, fail(CodeDocumentInvalid, "roster chain is empty")
	}
	genesisHash, err = RosterHash(versions[0])
	if err != nil {
		return "", nil, err
	}
	history, err = v.ResolveRosterHistory(genesisHash, versions)
	if err != nil {
		return "", nil, err
	}
	return genesisHash, history, nil
}

// ResolveRosterHistory replays the whole roster from the genesis hash the verifier recorded and returns the state of
// every version, in order: element n is version n+1. Its inputs are that hash and the envelopes, nothing else. A key
// revocation that names an earlier roster version is checked against that version's administrators
// (VerifyKeyRevocation). An error names the first version that fails, and then no states are returned.
func (v Verifier) ResolveRosterHistory(pinnedGenesisHash string, versions []Envelope) ([]RosterState, error) {
	if len(versions) == 0 {
		return nil, fail(CodeDocumentInvalid, "roster chain is empty")
	}
	state, err := v.AcceptGenesisRoster(versions[0], pinnedGenesisHash)
	if err != nil {
		return nil, err
	}
	history := []RosterState{state}
	for _, env := range versions[1:] {
		if state, err = v.AcceptRoster(state, env); err != nil {
			return nil, err
		}
		history = append(history, state)
	}
	return history, nil
}

// ResolveRoster replays the whole roster from the genesis hash the verifier recorded and returns the state of the last
// version. It is the single entry point a verifier needs for the roster once it has recorded a genesis: its inputs are
// that hash and the envelopes, nothing else.
// versions[0] is the genesis, and versions[n] is version n+1. An error names the first version that fails, and then
// the state is empty.
func (v Verifier) ResolveRoster(pinnedGenesisHash string, versions []Envelope) (RosterState, error) {
	history, err := v.ResolveRosterHistory(pinnedGenesisHash, versions)
	if err != nil {
		return RosterState{}, err
	}
	return history[len(history)-1], nil
}
