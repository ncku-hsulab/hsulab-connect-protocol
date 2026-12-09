package policy

import (
	"maps"
	"slices"
	"time"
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
// verified offline by replaying DeviceChain.AcceptLink from the empty chain. Delegation, when present, is a
// hsulab.session-key/1 envelope signed by a Passkey of this chain: it lends that chain's trust to a session
// key for the signatures of this envelope (PROTOCOL.md 12.3).
type ChainProof struct {
	Links      []Envelope `json:"links"`
	Delegation *Envelope  `json:"delegation,omitempty"`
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
	payload, _, err := v.verifySigners(env, pins, revoked, nil, v.now())
	return payload, err
}

// verifySigners is VerifySigners with extra trusted keys, at the verifier's clock now. The machine policy chain
// passes its own machine key here when it is pinned, so that a local reset can re-pin the signers (I4
// follow-ups). It also returns the keys that signed, so callers can apply the session-key rules.
func (v Verifier) verifySigners(env Envelope, pins []SignerChain, revoked map[string]RevokedKey, extra []PinnedKey, now time.Time) ([]byte, []PinnedKey, error) {
	return v.verifySignersWith(env, pins, revoked, extra, now, signerOptions{})
}

// signerOptions changes what verifySignersWith checks, for one caller only.
type signerOptions struct {
	// positionalRevocation skips the blanket refusal of any signature by a key in revoked. The caller then applies its
	// own revocation positions to the signatures (the admin roster does, see rosterRevokedAt). The chain proofs in the
	// envelope still replay against revoked, so forks of a revoked key's links are still refused.
	positionalRevocation bool
}

// verifySignersWith is verifySigners with the caller's options.
func (v Verifier) verifySignersWith(env Envelope, pins []SignerChain, revoked map[string]RevokedKey, extra []PinnedKey, now time.Time, opts signerOptions) ([]byte, []PinnedKey, error) {
	if len(env.Signatures) == 0 {
		return nil, nil, fail(CodeNoSignature, "envelope has no signatures")
	}
	if !opts.positionalRevocation {
		for _, sig := range env.Signatures {
			if _, bad := revoked[sig.KeyID]; bad {
				return nil, nil, fail(CodeSignerRevoked, "signing key %s is revoked", sig.KeyID)
			}
		}
	}
	trusted, err := v.trustedChainKeys(env, pins, revoked, now)
	if err != nil {
		return nil, nil, err
	}
	all := slices.Concat(trusted, extra)
	payload, err := v.VerifyEnvelope(env, all)
	if err != nil {
		return nil, nil, err
	}
	signers := make([]PinnedKey, 0, len(env.Signatures))
	for _, sig := range env.Signatures {
		if k, ok := findKey(all, sig.KeyID); ok {
			signers = append(signers, k)
		}
	}
	return payload, signers, nil
}

// now is the verifier's clock: Now when set, else the system clock.
func (v Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v Verifier) trustedChainKeys(env Envelope, pins []SignerChain, revoked map[string]RevokedKey, now time.Time) ([]PinnedKey, error) {
	if len(env.Chains) > MaxChainProofs {
		return nil, fail(CodeDocumentInvalid, "more than %d chain proofs", MaxChainProofs)
	}
	var trusted []PinnedKey
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 || len(proof.Links) > MaxChainLinks {
			return nil, fail(CodeDocumentInvalid, "chain proof must have 1 to %d links", MaxChainLinks)
		}
		chain, err := v.replayState("", proof.Links, revoked, true)
		if err != nil {
			return nil, err
		}
		members := slices.Clone(chain.Keys)
		if chain.HasPendingRoot() {
			// An implicit passkey root is trusted through a document the same Passkey signs (PK-1, extended in
			// PROTOCOL.md 12.3): this envelope, or this proof's delegation. Otherwise the proof trusts nothing.
			root := *chain.pendingRoot
			signsDelegation := proof.Delegation != nil && len(proof.Delegation.Signatures) == 1 && proof.Delegation.Signatures[0].KeyID == root.ID
			signsEnvelope := slices.ContainsFunc(env.Signatures, func(sig Signature) bool { return sig.KeyID == root.ID })
			if !signsDelegation && !signsEnvelope {
				continue
			}
			members = []PinnedKey{root}
		}
		if !rootPinned(pins, chain.UserID, members[0].ID) {
			// A proven chain that is not pinned is simply not trusted for this step.
			continue
		}
		trusted = append(trusted, members...)
		if proof.Delegation == nil {
			continue
		}
		delegator := ""
		if len(proof.Delegation.Signatures) == 1 {
			delegator = proof.Delegation.Signatures[0].KeyID
		}
		if _, bad := revoked[delegator]; bad {
			return nil, fail(CodeSignerRevoked, "the Passkey that delegated %s is revoked", delegator)
		}
		key, grant, err := v.VerifyDelegation(*proof.Delegation, members, now)
		if err != nil {
			return nil, err
		}
		if _, bad := revoked[key.ID]; bad {
			return nil, fail(CodeSignerRevoked, "session key %s is revoked", key.ID)
		}
		key.Session = &grant
		trusted = append(trusted, key)
	}
	return trusted, nil
}

// VerifyChain replays a chain proof (links from the root to the last link) from the empty chain. userID
// is the owner the chain must belong to; it may be empty when the first link names it. It returns the
// verified state, or an error when any link fails or the proof ends in an unlinked passkey root. A
// passkey root without a following link trusts no key.
func VerifyChain(userID string, links []Envelope, v Verifier) (DeviceChain, error) {
	return v.replayState(userID, links, nil, false)
}

// VerifyChainProof is VerifyChain for a chain proof that may end in an implicit passkey root (PROTOCOL.md
// 12.3.4). Such a chain has no Keys; HasPendingRoot reports it, and a verifier trusts the root only through
// a document the same Passkey signs (VerifyTerminalKey does this for terminal keys).
func VerifyChainProof(userID string, links []Envelope, v Verifier) (DeviceChain, error) {
	return v.replayState(userID, links, nil, true)
}

// replayState replays links from the empty chain (or from userID's empty chain) with the revocations applied.
//
//   - A link signed by a revoked key must sit below the key's ChainSeq (signer_revoked otherwise).
//   - Every revoked key that signed a link in the proof must have its canonical head reached by the proof:
//     the chain head must equal the key's HeadHash when the chain length is its ChainSeq. The hash chain
//     then fixes every earlier link, so a fork signed by the key is refused (revoked_signer_fork). A proof
//     that stops before ChainSeq cannot show that its links by the key are canonical, so it is refused too.
//     Connect and the daemon send the full chain of the signer, which reaches every revocation position.
//
// allowPending keeps a proof that ends in an implicit passkey root (the caller decides what it trusts).
func (v Verifier) replayState(userID string, links []Envelope, revoked map[string]RevokedKey, allowPending bool) (DeviceChain, error) {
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
	if chain.HasPendingRoot() && !allowPending {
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
