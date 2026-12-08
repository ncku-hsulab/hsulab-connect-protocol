package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// testPasskey is an ES256 passkey (P-256, COSE alg -7) for the WebAuthn tests.
type testPasskey struct {
	priv *ecdsa.PrivateKey
	pin  policy.PinnedKey
}

// testCOSEKey is the COSE_Key subset pkg/policy accepts for ES256.
type testCOSEKey struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func newTestPasskey(t *testing.T) testPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(testCOSEKey{Kty: 2, Alg: -7, Crv: 1, X: pub[1:33], Y: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	return testPasskey{priv: priv, pin: pin}
}

// assert returns a WebAuthn assertion over payload made for relying party rpID at origin https://rpID: user
// present and verified, challenge base64url(SHA-256(payload)).
func (k testPasskey) assert(t *testing.T, payload []byte, rpID string) policy.Signature {
	t.Helper()
	rp := sha256.Sum256([]byte(rpID))
	authData := append(slices.Clone(rp[:]), 0x05, 0, 0, 0, 1) // flags UP|UV, signature counter 1
	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   policy.HashBase64URL(payload),
		"origin":      "https://" + rpID,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(slices.Clone(authData), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return policy.Signature{
		Type:              policy.KeyTypeWebAuthn,
		KeyID:             k.pin.ID,
		AuthenticatorData: policy.EncodeBase64URL(authData),
		ClientDataJSON:    policy.EncodeBase64URL(clientData),
		Signature:         policy.EncodeBase64URL(sig),
	}
}
