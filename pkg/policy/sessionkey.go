package policy

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

// Login-bound browser signing (PROTOCOL.md 12.3). The Passkey assertion of a sign-in signs a
// hsulab.session-key/1 document that names a P-256 key the browser generated and cannot export. That key
// then signs like a chain member for the life of the document, within the rules below. It is never a chain
// member itself: it never signs a chain link, a chain root or another session-key document, so the
// append-only chain never depends on a delegation that expires.

// TypeSessionKey is the delegation document a sign-in Passkey signs.
const TypeSessionKey = "hsulab.session-key/1"

// KeyTypeP256 is a session key and its signature type: ECDSA P-256 with SHA-256, signature r‖s (64 bytes).
const KeyTypeP256 = "p256"

// MaxSessionKeyLifetime bounds expiresAt − issuedAt of a session key (the sign-in's 30 days).
const MaxSessionKeyLifetime = 30 * 24 * time.Hour

// HighRiskWindow is how long after its sign-in (the document's issuedAt) a session key may sign a high-risk
// document: granting SSH or administration.
const HighRiskWindow = 10 * time.Minute

// SessionKeyDoc is hsulab.session-key/1. It carries no userId: a discoverable sign-in does not know the
// account before the assertion, and the chain proof that carries the delegation binds the account.
type SessionKeyDoc struct {
	Type      string    `json:"type"`
	PublicKey string    `json:"publicKey"`
	KeyID     string    `json:"keyId"`
	Label     string    `json:"label"`
	Nonce     string    `json:"nonce"`
	IssuedAt  Timestamp `json:"issuedAt"`
	ExpiresAt Timestamp `json:"expiresAt"`
}

// SessionGrant is what a verified delegation lends a session key: who delegated and when.
type SessionGrant struct {
	// PasskeyKeyID is the chain Passkey that signed the delegation.
	PasskeyKeyID string
	IssuedAt     time.Time
	ExpiresAt    time.Time
}

// NewP256Key pins a session key from its 65-byte uncompressed point.
func NewP256Key(point []byte) (PinnedKey, error) {
	if len(point) != 65 || point[0] != 0x04 {
		return PinnedKey{}, fail(CodeKeyInvalid, "a session key is a 65-byte uncompressed P-256 point")
	}
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return PinnedKey{}, fail(CodeKeyInvalid, "session key is not on P-256")
	}
	return PinnedKey{ID: KeyIDFor(point), Type: KeyTypeP256, Public: slices.Clone(point)}, nil
}

// verifyP256 checks an ECDSA P-256 signature (r‖s, 64 bytes) over SHA-256(payload). High and low S are both
// accepted: signatures are never identifiers.
func verifyP256(key PinnedKey, sig Signature, payload []byte) error {
	raw, err := DecodeBase64URL(sig.Signature)
	if err != nil || len(raw) != 64 {
		return fail(CodeSignatureInvalid, "p256 signature by %s is not 64 bytes", key.ID)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.Public)
	if err != nil {
		return fail(CodeKeyInvalid, "session key %s: %v", key.ID, err)
	}
	digest := sha256.Sum256(payload)
	r := new(big.Int).SetBytes(raw[:32])
	s := new(big.Int).SetBytes(raw[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return fail(CodeSignatureInvalid, "p256 signature by %s does not verify", key.ID)
	}
	return nil
}

// IsSessionKeyPayload reports whether raw is a hsulab.session-key/1 document.
func IsSessionKeyPayload(raw []byte) bool {
	var head struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &head) == nil && head.Type == TypeSessionKey
}

// ParseSessionKey checks the structure of a session-key document (not its signature) and returns it with the
// key it delegates to.
func ParseSessionKey(raw []byte) (SessionKeyDoc, PinnedKey, error) {
	var doc SessionKeyDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "session key: %v", err)
	}
	if doc.Type != TypeSessionKey {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	point, err := DecodeBase64URL(doc.PublicKey)
	if err != nil {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "publicKey is not base64url")
	}
	key, err := NewP256Key(point)
	if err != nil {
		return SessionKeyDoc{}, PinnedKey{}, err
	}
	if doc.KeyID != key.ID {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "keyId does not match publicKey")
	}
	if !validLabel(doc.Label) {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "label must be 1..80 characters with no control characters")
	}
	if nonce, err := DecodeBase64URL(doc.Nonce); err != nil || len(nonce) < 16 || len(nonce) > 64 {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "nonce must be 16..64 bytes of base64url")
	}
	if doc.IssuedAt.IsZero() || doc.ExpiresAt.IsZero() || !doc.ExpiresAt.After(doc.IssuedAt.Time) {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "issuedAt must be before expiresAt")
	}
	if doc.ExpiresAt.Sub(doc.IssuedAt.Time) > MaxSessionKeyLifetime {
		return SessionKeyDoc{}, PinnedKey{}, fail(CodeSessionKeyInvalid, "a session key lasts at most %s", MaxSessionKeyLifetime)
	}
	return doc, key, nil
}

// VerifyDelegation verifies a session-key envelope against the Passkeys that may delegate (active passkey
// members of a proven chain) at the verifier's clock now. Exactly one signature, by one of those Passkeys.
func (v Verifier) VerifyDelegation(env Envelope, passkeys []PinnedKey, now time.Time) (PinnedKey, SessionGrant, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return PinnedKey{}, SessionGrant{}, err
	}
	doc, key, err := ParseSessionKey(raw)
	if err != nil {
		return PinnedKey{}, SessionGrant{}, err
	}
	if len(env.Signatures) != 1 || env.Signatures[0].Type != KeyTypeWebAuthn {
		return PinnedKey{}, SessionGrant{}, fail(CodeSessionKeyInvalid, "a session key is delegated by exactly one Passkey")
	}
	webauthn := make([]PinnedKey, 0, len(passkeys))
	for _, k := range passkeys {
		if k.Type == KeyTypeWebAuthn {
			webauthn = append(webauthn, k)
		}
	}
	if _, err := v.VerifyEnvelope(env, webauthn); err != nil {
		return PinnedKey{}, SessionGrant{}, err
	}
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return PinnedKey{}, SessionGrant{}, fail(CodeIssuedInFuture, "session key issuedAt is ahead of the clock")
	}
	if !now.Before(doc.ExpiresAt.Time) {
		return PinnedKey{}, SessionGrant{}, fail(CodeSessionKeyExpired, "session key %s expired", key.ID)
	}
	return key, SessionGrant{PasskeyKeyID: env.Signatures[0].KeyID, IssuedAt: doc.IssuedAt.Time, ExpiresAt: doc.ExpiresAt.Time}, nil
}

// CheckHighRisk applies the high-risk window to the session keys among signers: each must have signed within
// HighRiskWindow after its delegation (and not more than MaxClockSkew before it), by the document's issuedAt. The
// document must also be recent by the verifier's clock now: its issuedAt may not be earlier than
// now - MaxClockSkew - HighRiskWindow. So a session-signed high-risk document cannot be presented after its window has
// closed, even while the session key's delegation is still valid.
func CheckHighRisk(signers []PinnedKey, issuedAt, now time.Time) error {
	for _, k := range signers {
		if k.Session == nil {
			continue
		}
		if issuedAt.Before(k.Session.IssuedAt.Add(-MaxClockSkew)) || issuedAt.After(k.Session.IssuedAt.Add(HighRiskWindow)) {
			return fail(CodeSessionKeyStale, "session key %s signed a high-risk document more than %s after its sign-in", k.ID, HighRiskWindow)
		}
		if issuedAt.Before(now.Add(-MaxClockSkew - HighRiskWindow)) {
			return fail(CodeSessionKeyStale, "session key %s signed a high-risk document dated %s, before the high-risk window at %s", k.ID, issuedAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// signedBySession reports whether any of signers is a session key.
func signedBySession(signers []PinnedKey) bool {
	return slices.ContainsFunc(signers, func(k PinnedKey) bool { return k.Session != nil })
}

// validLabel is the device-link label rule: 1..80 characters with no control, format, line or paragraph
// separator characters (Portal's /[\p{C}\p{Zl}\p{Zp}]/).
func validLabel(label string) bool {
	if !utf8.ValidString(label) {
		return false
	}
	n := 0
	for _, r := range label {
		n++
		if unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return n >= 1 && n <= 80
}
