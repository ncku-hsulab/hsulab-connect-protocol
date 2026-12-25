package policy

import (
	"slices"
)

// TypeDeviceLink is the `type` of a device-link/1 document.
const TypeDeviceLink = "hsulab.device-link/1"

// DeviceLink adds one key to a user's signer chain (design doc section 4.2). It is signed by an
// existing chain key or passkey, or, for a Passkey, by Portal (portallink.go). The chain root (ChainSeq 0) is self-signed by its own key at
// first CLI sign-in.
type DeviceLink struct {
	Type     string    `json:"type"`
	UserID   string    `json:"userId"`
	ChainSeq uint64    `json:"chainSeq"`
	PrevHash string    `json:"prevHash"`
	NewKey   SignerRef `json:"newKey"`
	// NoiseKey is the X25519 static key (32 bytes, base64url) that a CLI device uses for Noise
	// (PROTOCOL.md Q4). Required when newKey is Ed25519, and forbidden for passkeys.
	NoiseKey string `json:"noiseKey,omitempty"`
	Label    string `json:"label"`
	// Kind is "" (a user device, the default) or "MACHINE": a link from the owner's chain to a
	// machine key and its Noise key, signed when enrollment is approved (PROTOCOL.md 12.2,
	// "Daemon-originated forwards"). A MACHINE key is never a signer for policies or links.
	Kind string `json:"kind,omitempty"`
}

// KindDevice and KindMachine are the DeviceLink kinds.
const (
	KindDevice  = ""
	KindMachine = "MACHINE"
)

// DeviceChain is a user's verified chain. Connect stores the links; the verifier (CLI or daemon
// that trusts the chain) rebuilds this state by replaying them.
type DeviceChain struct {
	UserID   string
	Length   uint64
	HeadHash string
	// Keys are the user's signing keys: the only keys that may sign links and policies.
	Keys []PinnedKey
	// Machines are the MACHINE-kind keys linked into the chain. They are recorded for the
	// owner's view and duplicate checks, never as signers.
	Machines []PinnedKey
	// pendingRoot is an implicit passkey root (chainSeq 0) that no verified link has followed yet.
	// It is the only signer for the next link, and it is not in Keys until that link is verified.
	pendingRoot *PinnedKey
}

// NewDeviceChain returns an empty chain for userID.
func NewDeviceChain(userID string) DeviceChain {
	return DeviceChain{UserID: userID}
}

// NewDeviceChainState rebuilds a chain from a stored snapshot. keys must be the active (unrevoked)
// keys, and the snapshot must come from links that already passed AcceptLink. Revoked keys must not
// be passed here, because AcceptLink trusts every key it is given.
func NewDeviceChainState(userID string, length uint64, headHash string, keys []PinnedKey) DeviceChain {
	return DeviceChain{UserID: userID, Length: length, HeadHash: headHash, Keys: slices.Clone(keys)}
}

// AcceptLink verifies the next link and returns the chain with it. verifyLinkSigner says who may sign it. A key can
// appear only once.
//
// Chain entry 0 may also be a passkey root (documents.go, passkeyroot.go): a signed hsulab.chain-root/1
// document, or the unsigned implicit root that Connect stores with the first link. The implicit root
// is pending until a verified link follows it.
func (c DeviceChain) AcceptLink(env Envelope, v Verifier) (DeviceLink, DeviceChain, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if isChainRootPayload(raw) {
		if len(env.Signatures) == 0 {
			next, err := c.acceptImplicitRoot(raw)
			return DeviceLink{}, next, err
		}
		_, next, err := c.AcceptRoot(env, v)
		return DeviceLink{}, next, err
	}
	if IsApprovalPayload(raw) {
		return c.acceptApprovalEntry(env, v)
	}
	var link DeviceLink
	if err := decodeStrict(raw, &link); err != nil {
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "device link: %v", err)
	}
	newKey, err := c.checkLink(link)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if err := c.verifyLinkSigner(env, raw, newKey, v); err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	next := DeviceChain{
		UserID:   c.UserID,
		Length:   c.Length + 1,
		HeadHash: HashBase64URL(raw),
		Keys:     slices.Clone(c.Keys),
		Machines: slices.Clone(c.Machines),
	}
	if c.pendingRoot != nil {
		// The implicit root becomes a member only now, through the link it signed.
		next.Keys = []PinnedKey{*c.pendingRoot}
	}
	if link.Kind == KindMachine {
		next.Machines = append(next.Machines, newKey)
	} else {
		next.Keys = append(next.Keys, newKey)
	}
	return link, next, nil
}

// checkLink checks everything about the next link except who signed it, and returns the key it adds.
func (c DeviceChain) checkLink(link DeviceLink) (PinnedKey, error) {
	if link.Type != TypeDeviceLink {
		return PinnedKey{}, fail(CodeDocumentTypeMismatch, "type %q", link.Type)
	}
	if link.UserID != c.UserID {
		return PinnedKey{}, fail(CodeDocumentInvalid, "userId does not match the chain")
	}
	if link.ChainSeq != c.Length {
		return PinnedKey{}, fail(CodeDeviceChainSeqMismatch, "chainSeq %d, expected %d", link.ChainSeq, c.Length)
	}
	// The head of an empty chain is empty.
	if link.PrevHash != c.HeadHash {
		return PinnedKey{}, fail(CodeDevicePrevHashMismatch, "prevHash does not match the chain head")
	}
	newKey, err := PinnedKeyFromRef(link.NewKey)
	if err != nil {
		return PinnedKey{}, err
	}
	if c.has(newKey.ID) {
		return PinnedKey{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	switch link.Kind {
	case KindDevice:
	case KindMachine:
		if newKey.Type != KeyTypeEd25519 || c.Length == 0 || c.pendingRoot != nil {
			return PinnedKey{}, fail(CodeMachineLinkInvalid, "machine links are non-root Ed25519 links")
		}
	default:
		return PinnedKey{}, fail(CodeDocumentInvalid, "device link kind %q", link.Kind)
	}
	if newKey.Type != KeyTypeEd25519 {
		if link.NoiseKey != "" {
			return PinnedKey{}, fail(CodeDocumentInvalid, "passkey links carry no noiseKey")
		}
		return newKey, nil
	}
	if noise, err := DecodeBase64URL(link.NoiseKey); err != nil || len(noise) != 32 {
		return PinnedKey{}, fail(CodeDocumentInvalid, "CLI device links need a 32-byte noiseKey")
	}
	return newKey, nil
}

func (c DeviceChain) has(id string) bool {
	_, key := findKey(c.Keys, id)
	_, machine := findKey(c.Machines, id)
	return key || machine || (c.pendingRoot != nil && c.pendingRoot.ID == id)
}

// verifyLinkSigner checks who signed the next link: the new key itself for a CLI root, the pending passkey root for
// the link after it, Portal for a member's Passkey, and a key of the chain for everything else.
func (c DeviceChain) verifyLinkSigner(env Envelope, raw []byte, newKey PinnedKey, v Verifier) error {
	if addedByPortal(env) {
		return v.verifyPortalLink(env, raw, c, newKey)
	}
	signers := c.Keys
	switch {
	case c.pendingRoot != nil:
		signers = []PinnedKey{*c.pendingRoot}
	case c.Length == 0:
		if newKey.Type != KeyTypeEd25519 {
			return fail(CodeDeviceKeyKindUnsupported, "chain root must be a CLI Ed25519 key")
		}
		signers = []PinnedKey{newKey}
	}
	_, err := v.VerifyEnvelope(env, signers)
	return err
}
