package policy

import (
	"crypto/ed25519"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

// A signature that is not WebAuthn has one form: it carries no WebAuthn field and no line break, which nothing signs and
// which could make a stored document as large as its sender likes.
func TestSignatureCarriesNothingUnsigned(t *testing.T) {
	devicePriv, device := testKey(t, 1)
	sessionPriv, session := testSessionKey(t)
	portalPriv, portal := testKey(t, 2)
	passkey := newSoftPasskey(t)
	v := Verifier{MemberKey: func(id string) (ed25519.PublicKey, bool) { return portal.Public, id == portal.ID }}

	const user = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	noise := EncodeBase64URL(make([]byte, 32))
	root, err := jcs.Marshal(DeviceLink{Type: TypeDeviceLink, UserID: user, NewKey: device.Ref("root"), NoiseKey: noise, Label: "root"})
	if err != nil {
		t.Fatal(err)
	}
	rootSig, err := SignEd25519(device, devicePriv, root)
	if err != nil {
		t.Fatal(err)
	}
	_, chain, err := NewDeviceChain(user).AcceptLink(NewEnvelope(root, rootSig), v)
	if err != nil {
		t.Fatal(err)
	}
	link, err := jcs.Marshal(DeviceLink{Type: TypeDeviceLink, UserID: user, ChainSeq: 1, PrevHash: chain.HeadHash, NewKey: passkey.pin.Ref("Passkey"), Label: "Passkey"})
	if err != nil {
		t.Fatal(err)
	}

	byKey := func(sig Signature) error {
		_, err := v.VerifyEnvelope(NewEnvelope(root, sig), []PinnedKey{device, session})
		return err
	}
	byPortal := func(sig Signature) error {
		_, _, err := chain.AcceptLink(NewEnvelope(link, sig), v)
		return err
	}
	for _, c := range []struct {
		sig    Signature
		verify func(Signature) error
	}{
		{rootSig, byKey},
		{signP256(t, sessionPriv, session, root), byKey},
		{SignPortalLink(portalPriv, link), byPortal},
	} {
		t.Run(c.sig.Type, func(t *testing.T) {
			if err := c.verify(c.sig); err != nil {
				t.Fatalf("a plain signature: %v", err)
			}
			withAuthData, withClientData, withLineBreak := c.sig, c.sig, c.sig
			withAuthData.AuthenticatorData = "x"
			withClientData.ClientDataJSON = "x"
			withLineBreak.Signature += "\n"
			if err := c.verify(withAuthData); CodeOf(err) != CodeSignatureTypeMismatch {
				t.Errorf("authenticatorData: %v", err)
			}
			if err := c.verify(withClientData); CodeOf(err) != CodeSignatureTypeMismatch {
				t.Errorf("clientDataJSON: %v", err)
			}
			if c.verify(withLineBreak) == nil {
				t.Error("a line break in the signature was accepted")
			}
		})
	}
}
