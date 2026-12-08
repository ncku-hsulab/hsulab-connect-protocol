package core

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// verifyGenesis checks that the target machine is the one the owner enrolled, before anything is connected
// (PROTOCOL.md S6, and the trust anchor rule of the web terminal). The enrollment approval bundle is verified by
// the rules hsulab-cli's VerifyTarget uses: the bundle's own signatures and chain proofs against the signer set it
// embeds, with no revocation list and no clock. Passkey signatures are checked for the page's relying party ID,
// with the origin https://RPID (the same Verifier shape hsulab-connect uses: RPID and allowed origins). Then it must name this machine and its keys, and one of its
// signer chains must be rooted in a trust anchor that Portal lists for the owner.
func verifyGenesis(p params) error {
	env, err := policy.DecodeEnvelope(p.genesis)
	if err != nil {
		return fmt.Errorf("genesis: %w", err)
	}
	v := policy.Verifier{RPID: p.rpID, Origins: []string{"https://" + p.rpID}}
	ap, err := v.VerifyGenesisBundle(env, nil)
	if err != nil {
		return fmt.Errorf("genesis: %w", err)
	}
	g := ap.Genesis
	machineKey, err := policy.PinnedKeyFromRef(ap.MachineLink.NewKey)
	if err != nil {
		return fmt.Errorf("genesis machine key: %w", err)
	}
	switch {
	case g.MachineID != p.machineID:
		return errors.New("genesis names another machine")
	case machineKey.Type != policy.KeyTypeEd25519 || !bytes.Equal(machineKey.Public, p.machineKey):
		return errors.New("genesis machine key is not machinePublicKey")
	case machineKey.ID != p.genesisKeyID || g.MachineKeyID != p.genesisKeyID:
		return errors.New("genesis machine key ID is not genesisKeyId")
	case g.NoiseKeyID != policy.KeyIDFor(p.targetNoise):
		return errors.New("genesis noise key is not targetNoiseKey")
	case !anchored(g.Signers, p.trustAnchors):
		return errors.New("no genesis signer chain is rooted in a trust anchor")
	}
	return nil
}

// anchored reports whether one of the signer chains is rooted in an anchor.
func anchored(signers []policy.SignerChain, anchors []string) bool {
	return slices.ContainsFunc(signers, func(s policy.SignerChain) bool {
		return slices.Contains(anchors, s.RootKeyID)
	})
}
