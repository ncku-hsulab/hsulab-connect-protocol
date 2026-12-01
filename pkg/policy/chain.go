package policy

import (
	"maps"
	"slices"
)

// Limits on chain proofs carried by one envelope. They bound the work a verifier does before
// it checks any signature.
const (
	MaxChainProofs = 8
	MaxChainLinks  = 32
)

// SignerChain pins one user's device-link chain as a signer of machine-policy/1 (PROTOCOL.md
// section 4.1, decision Q3). Any active key that is a member of that chain may sign, and the
// chain must be proven inside the envelope by a ChainProof whose root is RootKeyID.
type SignerChain struct {
	UserID    string `json:"userId"`
	RootKeyID string `json:"chainRootKeyId"`
}

// RevokedKey is the revocation position of one device key (PROTOCOL.md 12.1a). ChainSeq is the chain length
// at revocation. HeadHash is the canonical chain head at that length: the hash of the link at ChainSeq-1, as
// LinkHeadHash computes it. A proof that carries a link signed by the key must replay through this head, so
// every such link is on the canonical chain. A fork of the key's own links does not, and is refused.
type RevokedKey struct {
	ChainSeq uint64 `json:"revokedAtChainSeq"`
	HeadHash string `json:"revokedAtHeadHash"`
}

// LinkHeadHash returns the chain head hash after env, which is the HeadHash of a DeviceChain that has
// accepted env as its last link. Connect uses it to build the head of a revocation.
func LinkHeadHash(env Envelope) (string, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return "", err
	}
	return HashBase64URL(raw), nil
}

// ChainProof is a device-link chain from its self-signed root (links[0]) to the signing key. It is
// verified offline by replaying DeviceChain.AcceptLink from the empty chain.
type ChainProof struct {
	Links []Envelope `json:"links"`
}

// Validate checks the structure of a pinned chain.
func (c SignerChain) Validate() error {
	if !uuidPattern.MatchString(c.UserID) {
		return fail(CodeDocumentInvalid, "signer userId is not a UUID")
	}
	if !keyIDPattern.MatchString(c.RootKeyID) {
		return fail(CodeDocumentInvalid, "signer chainRootKeyId is not a key ID")
	}
	return nil
}

// VerifySigners verifies env against the pinned chains. The trusted keys are the members of
// every proven chain whose root is pinned for the same user. revoked maps a revoked device key ID to
// its RevokedKey position. A new signature by any revoked key is rejected. A proof whose links by a revoked
// key are not on the canonical chain is rejected too (replayState). Passkey links were verified with UV by AcceptLink.
func (v Verifier) VerifySigners(env Envelope, pins []SignerChain, revoked map[string]RevokedKey) ([]byte, error) {
	return v.verifySigners(env, pins, revoked, nil)
}

// verifySigners is VerifySigners with extra trusted keys. The machine policy chain passes its own machine
// key here when it is pinned, so that a local reset can re-pin the signers (I4 follow-ups).
func (v Verifier) verifySigners(env Envelope, pins []SignerChain, revoked map[string]RevokedKey, extra []PinnedKey) ([]byte, error) {
	if len(env.Signatures) == 0 {
		return nil, fail(CodeNoSignature, "envelope has no signatures")
	}
	for _, sig := range env.Signatures {
		if _, bad := revoked[sig.KeyID]; bad {
			return nil, fail(CodeSignerRevoked, "signing key %s is revoked", sig.KeyID)
		}
	}
	trusted, err := v.trustedChainKeys(env, pins, revoked)
	if err != nil {
		return nil, err
	}
	return v.VerifyEnvelope(env, append(trusted, extra...))
}

func (v Verifier) trustedChainKeys(env Envelope, pins []SignerChain, revoked map[string]RevokedKey) ([]PinnedKey, error) {
	if len(env.Chains) > MaxChainProofs {
		return nil, fail(CodeDocumentInvalid, "more than %d chain proofs", MaxChainProofs)
	}
	var trusted []PinnedKey
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 || len(proof.Links) > MaxChainLinks {
			return nil, fail(CodeDocumentInvalid, "chain proof must have 1 to %d links", MaxChainLinks)
		}
		keys, userID, err := v.replayChain(proof.Links, revoked)
		if err != nil {
			return nil, err
		}
		if !rootPinned(pins, userID, keys[0].ID) {
			// A proven chain that is not pinned is simply not trusted for this step.
			continue
		}
		trusted = append(trusted, keys...)
	}
	return trusted, nil
}

// replayChain verifies links in order from the empty chain and returns the member keys (root first)
// and the user ID. The rules of replayState apply.
func (v Verifier) replayChain(links []Envelope, revoked map[string]RevokedKey) ([]PinnedKey, string, error) {
	chain, err := v.replayState("", links, revoked)
	if err != nil {
		return nil, "", err
	}
	return slices.Clone(chain.Keys), chain.UserID, nil
}

// VerifyChain replays a chain proof (links from the root to the last link) from the empty chain. userID
// is the owner the chain must belong to; it may be empty when the first link names it. It returns the
// verified state, or an error when any link fails or the proof ends in an unlinked passkey root. A
// passkey root without a following link trusts no key.
func VerifyChain(userID string, links []Envelope, v Verifier) (DeviceChain, error) {
	return v.replayState(userID, links, nil)
}

// replayState replays links from the empty chain (or from userID's empty chain) with the revocations applied.
//
//   - A link signed by a revoked key must sit below the key's ChainSeq (signer_revoked otherwise).
//   - Every revoked key that signed a link in the proof must have its canonical head reached by the proof:
//     the chain head must equal the key's HeadHash when the chain length is its ChainSeq. The hash chain
//     then fixes every earlier link, so a fork signed by the key is refused (revoked_signer_fork). A proof
//     that stops before ChainSeq cannot show that its links by the key are canonical, so it is refused too.
//     Connect and the daemon send the full chain of the signer, which reaches every revocation position.
func (v Verifier) replayState(userID string, links []Envelope, revoked map[string]RevokedKey) (DeviceChain, error) {
	if len(links) == 0 {
		return DeviceChain{}, fail(CodeDocumentInvalid, "chain proof has no links")
	}
	if userID == "" {
		var err error
		if userID, err = chainUserID(links); err != nil {
			return DeviceChain{}, err
		}
	}
	chain := NewDeviceChain(userID)
	signedRevoked := map[string]bool{}
	canonical := map[string]bool{}
	for _, link := range links {
		for _, sig := range link.Signatures {
			if at, bad := revoked[sig.KeyID]; bad {
				if chain.Length >= at.ChainSeq {
					return DeviceChain{}, fail(CodeSignerRevoked, "chain link %d signed by key %s revoked at chain length %d", chain.Length, sig.KeyID, at.ChainSeq)
				}
				signedRevoked[sig.KeyID] = true
			}
		}
		_, next, err := chain.AcceptLink(link, v)
		if err != nil {
			return DeviceChain{}, err
		}
		chain = next
		for id, at := range revoked {
			if at.ChainSeq == chain.Length && chain.HeadHash == at.HeadHash {
				canonical[id] = true
			}
		}
	}
	for id := range signedRevoked {
		if !canonical[id] {
			return DeviceChain{}, fail(CodeRevokedSignerFork, "a link signed by revoked key %s is not on the canonical chain", id)
		}
	}
	if chain.HasPendingRoot() {
		return DeviceChain{}, fail(CodePasskeyRootUnlinked, "passkey root is not followed by a link it signed")
	}
	return chain, nil
}

// chainUserID returns the user that a chain proof names: the userId of its first entry that carries one.
// A passkey root names its user in the document (PROTOCOL.md 12.1, PK-1 follow-ups).
func chainUserID(links []Envelope) (string, error) {
	raw, err := decodePayloadBytes(links[0])
	if err != nil {
		return "", err
	}
	if !isChainRootPayload(raw) {
		return linkUserID(links[0])
	}
	var doc ChainRootDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return "", fail(CodeDocumentInvalid, "chain root: %v", err)
	}
	return doc.UserID, nil
}

func linkUserID(env Envelope) (string, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return "", err
	}
	var link DeviceLink
	if err := decodeStrict(raw, &link); err != nil {
		return "", fail(CodeDocumentInvalid, "device link: %v", err)
	}
	return link.UserID, nil
}

func rootPinned(pins []SignerChain, userID, rootKeyID string) bool {
	for _, p := range pins {
		if p.UserID == userID && p.RootKeyID == rootKeyID {
			return true
		}
	}
	return false
}

// validateSignerChains checks a signer set: non-empty, valid entries, no duplicate user.
func validateSignerChains(signers []SignerChain) error {
	if len(signers) == 0 {
		return fail(CodeDocumentInvalid, "signer set is empty")
	}
	seen := map[string]bool{}
	for _, s := range signers {
		if err := s.Validate(); err != nil {
			return err
		}
		if seen[s.UserID] {
			return fail(CodeDocumentInvalid, "duplicate signer user %s", s.UserID)
		}
		seen[s.UserID] = true
	}
	return nil
}

// cloneRevoked copies a revoked-key map (nil becomes empty).
func cloneRevoked(m map[string]RevokedKey) map[string]RevokedKey {
	if m == nil {
		return map[string]RevokedKey{}
	}
	return maps.Clone(m)
}
