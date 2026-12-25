package policy

import (
	"slices"
	"time"
)

// Limits on chain proofs carried by one envelope. They bound the work a verifier does before
// it checks any signature.
//
// MaxChainLinks is the most links in one chain proof, and every check that counts a chain reads this one constant. An
// administrator's chain gains a link for each approved machine, so 32 was too small for a long-lived account. 1024 links
// of a passkey-rooted chain are about 1.5 MB of JSON, so MaxRequesterProof is sized for it. An envelope carries at most
// MaxChainProofs proofs, so its chain links total at most MaxChainProofs * MaxChainLinks.
const (
	MaxChainProofs = 8
	MaxChainLinks  = 1024
)

// SignerChain pins one user's device-link chain as a signer of machine-policy/1 (PROTOCOL.md
// section 4.1, decision Q3). Any active key that is a member of that chain may sign, and the
// chain must be proven inside the envelope by a ChainProof whose root is RootKeyID.
type SignerChain struct {
	UserID    string `json:"userId"`
	RootKeyID string `json:"chainRootKeyId"`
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

// VerifySigners verifies env against the pinned chains. The trusted keys are the live members of every proven chain
// whose root is pinned for the same user. revoked is read per chain owner: a key revoked in one member's chain still
// counts through another member's. A proof whose links by a revoked key are not on the canonical chain is rejected
// (ReplayChain). Passkey links were verified with UV by AcceptLink.
func (v Verifier) VerifySigners(env Envelope, pins []SignerChain, revoked Revocations) ([]byte, error) {
	payload, _, err := v.verifySigners(env, pins, revoked, nil, v.now())
	return payload, err
}

// verifySigners is VerifySigners with extra trusted keys, at time now. The machine policy chain passes its own
// machine key here when it is pinned, so that a local reset can re-pin the signers (I4 follow-ups). It also returns
// the keys that signed, so callers can apply the session-key rules.
func (v Verifier) verifySigners(env Envelope, pins []SignerChain, revoked Revocations, extra []PinnedKey, now time.Time) ([]byte, []PinnedKey, error) {
	if len(env.Signatures) == 0 {
		return nil, nil, fail(CodeNoSignature, "envelope has no signatures")
	}
	trusted, err := v.trustedChainKeys(env, pins, revoked, now)
	if err != nil {
		return nil, nil, err
	}
	all := slices.Concat(trusted, extra)
	for _, sig := range env.Signatures {
		if _, ok := findKey(all, sig.KeyID); !ok && revokedByPinned(pins, revoked, sig.KeyID) {
			return nil, nil, fail(CodeSignerRevoked, "signing key %s is revoked", sig.KeyID)
		}
	}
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

// revokedByPinned reports whether keyID is revoked in the chain of a pinned user. It only names the reason for a signer
// that no chain vouches for.
func revokedByPinned(pins []SignerChain, revoked Revocations, keyID string) bool {
	return slices.ContainsFunc(pins, func(p SignerChain) bool { return revoked.Has(p.UserID, keyID) })
}

// now is the verifier's clock: Now when set, else the system clock.
func (v Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// trustedChainKeys returns the live keys of the proven chains that are pinned, and the session keys they delegate to.
func (v Verifier) trustedChainKeys(env Envelope, pins []SignerChain, revoked Revocations, now time.Time) ([]PinnedKey, error) {
	if len(env.Chains) > MaxChainProofs {
		return nil, fail(CodeDocumentInvalid, "more than %d chain proofs", MaxChainProofs)
	}
	var trusted []PinnedKey
	for _, proof := range env.Chains {
		_, chain, err := v.ReplayChain(proof.Links, revoked)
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
		// The root is an anchor and may be revoked. The keys that sign may not.
		members = slices.DeleteFunc(members, func(k PinnedKey) bool { return revoked.Has(chain.UserID, k.ID) })
		trusted = append(trusted, members...)
		if proof.Delegation == nil {
			continue
		}
		delegator := ""
		if len(proof.Delegation.Signatures) == 1 {
			delegator = proof.Delegation.Signatures[0].KeyID
		}
		if revoked.Has(chain.UserID, delegator) {
			return nil, fail(CodeSignerRevoked, "the Passkey that delegated %s is revoked", delegator)
		}
		key, grant, err := v.VerifyDelegation(*proof.Delegation, members, now)
		if err != nil {
			return nil, err
		}
		if revoked.Has(chain.UserID, key.ID) {
			return nil, fail(CodeSignerRevoked, "session key %s is revoked", key.ID)
		}
		key.Session = &grant
		trusted = append(trusted, key)
	}
	return trusted, nil
}

// VerifyChain replays a chain proof (links from the root to the last link) from the empty chain, with no revocations.
// userID is the owner the chain must belong to; it may be empty when the first link names it. A proof that ends in an
// unlinked passkey root is refused, because such a root trusts no key.
func VerifyChain(userID string, links []Envelope, v Verifier) (DeviceChain, error) {
	_, chain, err := v.ReplayChain(links, nil)
	if err != nil {
		return DeviceChain{}, err
	}
	if userID != "" && chain.UserID != userID {
		return DeviceChain{}, fail(CodeDocumentInvalid, "userId does not match the chain")
	}
	if chain.HasPendingRoot() {
		return DeviceChain{}, fail(CodePasskeyRootUnlinked, "passkey root is not followed by a link it signed")
	}
	return chain, nil
}

// ReplayChain replays a chain proof of 1 to MaxChainLinks links from the empty chain of the user it names, with that
// user's revocations. Like AcceptLink it returns the last link accepted, the inner MACHINE link for an approval bundle and
// an empty one for a chain root. The caller checks that the returned UserID and root are the ones it trusts.
//
//   - A link signed by a revoked key must sit below the key's ChainSeq (signer_revoked otherwise).
//   - Every revoked key that signed a link in the proof must have its canonical head reached by the proof:
//     the chain head must equal the key's HeadHash when the chain length is its ChainSeq. The hash chain
//     then fixes every earlier link, so a fork signed by the key is refused (revoked_signer_fork). A proof
//     that stops before ChainSeq cannot show that its links by the key are canonical, so it is refused too.
//     Connect and the daemon send the full chain of the signer, which reaches every revocation position.
//
// The returned chain keeps its revoked keys: they name the chain and its history, and whether the key that signs or
// asks is live is checked where that key is used. A proof may end in an implicit passkey root (PROTOCOL.md 12.3.4).
// Such a chain has no Keys, HasPendingRoot reports it, and the root is trusted only through a document that the same
// Passkey signs (VerifyTerminalKey does this for terminal keys).
func (v Verifier) ReplayChain(links []Envelope, revoked Revocations) (DeviceLink, DeviceChain, error) {
	if len(links) == 0 || len(links) > MaxChainLinks {
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "chain proof must have 1 to %d links", MaxChainLinks)
	}
	userID, err := chainUserID(links)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	var last DeviceLink
	chain := NewDeviceChain(userID)
	positions := revoked.Of(userID)
	signedRevoked := map[string]bool{}
	canonical := map[string]bool{}
	for _, entry := range links {
		for _, sig := range entry.Signatures {
			if at, bad := positions[sig.KeyID]; bad {
				if chain.Length >= at.ChainSeq {
					return DeviceLink{}, DeviceChain{}, fail(CodeSignerRevoked, "chain link %d signed by key %s revoked at chain length %d", chain.Length, sig.KeyID, at.ChainSeq)
				}
				signedRevoked[sig.KeyID] = true
			}
		}
		if last, chain, err = chain.AcceptLink(entry, v); err != nil {
			return DeviceLink{}, DeviceChain{}, err
		}
		for id, at := range positions {
			if at.ChainSeq == chain.Length && chain.HeadHash == at.HeadHash {
				canonical[id] = true
			}
		}
	}
	for id := range signedRevoked {
		if !canonical[id] {
			return DeviceLink{}, DeviceChain{}, fail(CodeRevokedSignerFork, "a link signed by revoked key %s is not on the canonical chain", id)
		}
	}
	return last, chain, nil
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
