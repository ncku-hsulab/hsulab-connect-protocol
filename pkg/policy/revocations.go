package policy

import "maps"

// RevokedKey is the revocation position of one device key (PROTOCOL.md 12.1a). ChainSeq is the chain length
// at revocation. HeadHash is the canonical chain head at that length: the hash of the link at ChainSeq-1, as
// LinkHeadHash computes it. A proof that carries a link signed by the key must replay through this head, so
// every such link is on the canonical chain. A fork of the key's own links does not, and is refused.
type RevokedKey struct {
	ChainSeq uint64 `json:"revokedAtChainSeq"`
	HeadHash string `json:"revokedAtHeadHash"`
}

// Revocations holds the revoked keys of every member: user ID, then key ID. A revocation counts only for the member
// whose chain it names (PROTOCOL.md 12.35 rule 5), because two members' chains may hold the same key. The zero value
// revokes nothing. A value is never changed in place: With returns a copy, so holders may share it.
type Revocations map[string]map[string]RevokedKey

// Of returns the revoked keys of userID's chain, by key ID. The caller must not change the result.
func (r Revocations) Of(userID string) map[string]RevokedKey { return r[userID] }

// Has reports whether keyID is revoked in userID's chain.
func (r Revocations) Has(userID, keyID string) bool {
	_, ok := r.Of(userID)[keyID]
	return ok
}

// HasMachineKey reports whether the key of a machine is revoked. Only the owner of a personal machine can revoke it: a lab
// machine belongs to no person and ends by removal alone, whatever happens to the chain of the administrator who enrolled
// it (PROTOCOL.md 12.35 rule 5). kind and ownerUserID come from the machine's verified documents.
func (r Revocations) HasMachineKey(kind, ownerUserID, keyID string) bool {
	return kind != "LAB" && r.Has(ownerUserID, keyID)
}

// With returns r with keyID revoked in userID's chain at the position at, which replaces an earlier one.
func (r Revocations) With(userID, keyID string, at RevokedKey) Revocations {
	next := maps.Clone(r)
	if next == nil {
		next = Revocations{}
	}
	keys := maps.Clone(r.Of(userID))
	if keys == nil {
		keys = map[string]RevokedKey{}
	}
	keys[keyID] = at
	next[userID] = keys
	return next
}
