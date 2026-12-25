package policy

import "crypto/ed25519"

// SignaturePortal is the signature type of a Portal member key. It is valid in one place only: a device link that
// adds a Passkey to its member's chain (PROTOCOL.md 12.36).
const SignaturePortal = "portal"

// SignPortalLink signs a device link payload with a Portal member key.
func SignPortalLink(private ed25519.PrivateKey, payload []byte) Signature {
	public := private.Public().(ed25519.PublicKey)
	return Signature{Type: SignaturePortal, KeyID: KeyIDFor(public), Signature: EncodeBase64URL(ed25519.Sign(private, payload))}
}

// addedByPortal reports whether env is signed by Portal instead of a key of the chain.
func addedByPortal(env Envelope) bool {
	return len(env.Signatures) == 1 && env.Signatures[0].Type == SignaturePortal
}

// verifyPortalLink checks a link that Portal signed. Portal vouches for its members' Passkeys and for nothing else:
// a computer or a machine key still needs a key of the chain, and Portal never starts a chain. The link may follow an
// implicit root: a chain counts only where its root is pinned or bound to the member, signed or not.
func (v Verifier) verifyPortalLink(env Envelope, payload []byte, c DeviceChain, newKey PinnedKey) error {
	if newKey.Type != KeyTypeWebAuthn || c.Length == 0 {
		return fail(CodePortalLinkInvalid, "Portal may only add a Passkey to an existing chain")
	}
	sig := env.Signatures[0]
	if err := sig.checkFields(); err != nil {
		return err
	}
	if v.MemberKey == nil {
		return fail(CodeSignerNotInPreviousSet, "no Portal member key is trusted")
	}
	public, ok := v.MemberKey(sig.KeyID)
	if !ok || KeyIDFor(public) != sig.KeyID {
		return fail(CodeSignerNotInPreviousSet, "Portal member key %s is not trusted", sig.KeyID)
	}
	raw, err := DecodeBase64URL(sig.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, payload, raw) {
		return fail(CodeSignatureInvalid, "Portal's signature by %s does not verify", sig.KeyID)
	}
	return nil
}
