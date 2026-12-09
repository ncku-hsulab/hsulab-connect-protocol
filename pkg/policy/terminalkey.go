package policy

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"time"
)

// Web terminal keys (PROTOCOL.md 12.8). A browser that opens a terminal generates an Ed25519 key (the relay
// hello) and an X25519 key (the Noise static key) as non-extractable WebCrypto keys, and a Passkey of the
// person's chain, or a session key delegated by one within HighRiskWindow, signs a hsulab.terminal-key/1
// document that names both. The key opens SSH to one machine only. It is not a chain member: it never signs
// links, policies or delegations, and no verifier here trusts it as a signer.

// TypeTerminalKey is the document that authorizes one browser terminal.
const TypeTerminalKey = "hsulab.terminal-key/1"

// MaxTerminalKeyLifetime bounds expiresAt − issuedAt of a terminal key.
const MaxTerminalKeyLifetime = 8 * time.Hour

// TerminalOpenWindow is how long after its issuedAt a terminal key may open new streams. A stream opened in
// the window stays up until expiresAt or revocation.
const TerminalOpenWindow = 10 * time.Minute

// TerminalKeyDoc is hsulab.terminal-key/1.
type TerminalKeyDoc struct {
	Type       string    `json:"type"`
	UserID     string    `json:"userId"`
	MachineID  string    `json:"machineId"`
	PublicKey  string    `json:"publicKey"`
	KeyID      string    `json:"keyId"`
	NoiseKey   string    `json:"noiseKey"`
	NoiseKeyID string    `json:"noiseKeyId"`
	Label      string    `json:"label"`
	Nonce      string    `json:"nonce"`
	IssuedAt   Timestamp `json:"issuedAt"`
	ExpiresAt  Timestamp `json:"expiresAt"`
}

// TerminalKey is a verified terminal key.
type TerminalKey struct {
	UserID    string
	MachineID string
	// Key is the Ed25519 key that signs the relay hello; Key.ID is the terminal key ID.
	Key PinnedKey
	// NoiseKey is the 32-byte X25519 key the browser uses as its Noise static key.
	NoiseKey  []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
	// SignerKeyID is the key that signed the document: a Passkey of the chain, or a session key.
	SignerKeyID string
	// DelegationKeyID is the Passkey that signed the session key's delegation when SignerKeyID is a session
	// key, and empty when a Passkey signed the document itself. A verifier checks SignerKeyID,
	// DelegationKeyID and Key.ID against its revocations.
	DelegationKeyID string
}

// CanOpen reports whether the key may open a new stream at now: inside the open window and before expiresAt.
func (k TerminalKey) CanOpen(now time.Time) error {
	if !now.Before(k.ExpiresAt) {
		return fail(CodeTerminalKeyExpired, "terminal key %s expired", k.Key.ID)
	}
	if !now.Before(k.IssuedAt.Add(TerminalOpenWindow)) {
		return fail(CodeTerminalKeyClosed, "terminal key %s opens no new stream more than %s after it was issued", k.Key.ID, TerminalOpenWindow)
	}
	return nil
}

// validX25519 reports whether public is an X25519 key with which a DH yields a non-zero secret: low-order
// points (all-zero result) are refused at registration, not only at the first handshake.
func validX25519(public []byte) bool {
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return false
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	_, err = probe.ECDH(peer)
	return err == nil
}

// IsTerminalKeyPayload reports whether raw is a hsulab.terminal-key/1 document.
func IsTerminalKeyPayload(raw []byte) bool {
	var head struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &head) == nil && head.Type == TypeTerminalKey
}

// ParseTerminalKey checks the structure of a terminal-key document (not its signature or the clock) and
// returns it with its Ed25519 key and X25519 Noise key.
func ParseTerminalKey(raw []byte) (TerminalKeyDoc, PinnedKey, []byte, error) {
	var doc TerminalKeyDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "terminal key: %v", err)
	}
	if doc.Type != TypeTerminalKey {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if !uuidPattern.MatchString(doc.UserID) || !uuidPattern.MatchString(doc.MachineID) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "userId and machineId must be UUIDs")
	}
	public, err := DecodeBase64URL(doc.PublicKey)
	if err != nil {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "publicKey is not base64url")
	}
	key, err := NewEd25519Key(public)
	if err != nil {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "publicKey: %v", err)
	}
	if doc.KeyID != key.ID {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "keyId does not match publicKey")
	}
	noise, err := DecodeBase64URL(doc.NoiseKey)
	if err != nil || len(noise) != 32 {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "noiseKey must be 32 bytes of base64url")
	}
	if !validX25519(noise) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "noiseKey is not a usable X25519 key")
	}
	if doc.NoiseKeyID != KeyIDFor(noise) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "noiseKeyId does not match noiseKey")
	}
	if bytes.Equal(public, noise) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "publicKey and noiseKey must differ")
	}
	if !validLabel(doc.Label) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "label must be 1..80 characters with no control characters")
	}
	if nonce, err := DecodeBase64URL(doc.Nonce); err != nil || len(nonce) < 16 || len(nonce) > 64 {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "nonce must be 16..64 bytes of base64url")
	}
	if doc.IssuedAt.IsZero() || doc.ExpiresAt.IsZero() || !doc.ExpiresAt.After(doc.IssuedAt.Time) {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "issuedAt must be before expiresAt")
	}
	if doc.ExpiresAt.Sub(doc.IssuedAt.Time) > MaxTerminalKeyLifetime {
		return TerminalKeyDoc{}, PinnedKey{}, nil, fail(CodeTerminalKeyInvalid, "a terminal key lasts at most %s", MaxTerminalKeyLifetime)
	}
	return doc, key, noise, nil
}

// VerifyTerminalKey verifies a terminal-key envelope against the signer's verified chain at the verifier's
// clock now. The envelope has exactly one signature:
//
//   - webauthn, by a Passkey in chain.Keys, with delegation nil; or
//   - p256, by the session key that delegation (a hsulab.session-key/1 envelope signed by a Passkey in
//     chain.Keys) names, with the document's issuedAt no more than HighRiskWindow after the delegation's
//     issuedAt and no more than MaxClockSkew before it.
//
// The document's userId must be chain.UserID, its issuedAt no later than now + MaxClockSkew, and now before
// expiresAt. Revocations are the caller's: check Key.ID, SignerKeyID and DelegationKeyID of the result. The
// open window is not checked here; call CanOpen before a stream opens.
func (v Verifier) VerifyTerminalKey(env Envelope, chain DeviceChain, delegation *Envelope, now time.Time) (TerminalKey, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return TerminalKey{}, err
	}
	doc, key, noise, err := ParseTerminalKey(raw)
	if err != nil {
		return TerminalKey{}, err
	}
	if doc.UserID != chain.UserID {
		return TerminalKey{}, fail(CodeTerminalKeyInvalid, "userId does not match the chain")
	}
	if len(env.Signatures) != 1 {
		return TerminalKey{}, fail(CodeTerminalKeyInvalid, "a terminal key has exactly one signature")
	}
	passkeys := make([]PinnedKey, 0, len(chain.Keys)+1)
	for _, k := range chain.Keys {
		if k.Type == KeyTypeWebAuthn {
			passkeys = append(passkeys, k)
		}
	}
	if chain.pendingRoot != nil {
		// The first signature doubles as the root (12.3.4): an implicit passkey root is trusted through a
		// document the same Passkey signs, here the terminal key itself or its delegation. Only that Passkey's
		// signature verifies against it, so adding it as a candidate is exactly that rule.
		passkeys = append(passkeys, *chain.pendingRoot)
	}
	out := TerminalKey{
		UserID: doc.UserID, MachineID: doc.MachineID, Key: key, NoiseKey: noise,
		IssuedAt: doc.IssuedAt.Time, ExpiresAt: doc.ExpiresAt.Time, SignerKeyID: env.Signatures[0].KeyID,
	}
	switch env.Signatures[0].Type {
	case KeyTypeWebAuthn:
		if delegation != nil {
			return TerminalKey{}, fail(CodeTerminalKeyInvalid, "a Passkey-signed terminal key carries no delegation")
		}
		if _, err := v.VerifyEnvelope(env, passkeys); err != nil {
			return TerminalKey{}, err
		}
	case KeyTypeP256:
		if delegation == nil {
			return TerminalKey{}, fail(CodeTerminalKeyInvalid, "a session-key signature needs its delegation")
		}
		session, grant, err := v.VerifyDelegation(*delegation, passkeys, now)
		if err != nil {
			return TerminalKey{}, err
		}
		session.Session = &grant
		if _, err := v.VerifyEnvelope(env, []PinnedKey{session}); err != nil {
			return TerminalKey{}, err
		}
		if err := CheckHighRisk([]PinnedKey{session}, doc.IssuedAt.Time, now); err != nil {
			return TerminalKey{}, err
		}
		out.DelegationKeyID = grant.PasskeyKeyID
	default:
		return TerminalKey{}, fail(CodeTerminalKeyInvalid, "a terminal key is signed by a Passkey or a session key")
	}
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return TerminalKey{}, fail(CodeIssuedInFuture, "terminal key issuedAt is ahead of the clock")
	}
	if !now.Before(doc.ExpiresAt.Time) {
		return TerminalKey{}, fail(CodeTerminalKeyExpired, "terminal key %s expired", key.ID)
	}
	return out, nil
}
