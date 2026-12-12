package docs

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// CommitmentType binds a private policy and its public card to one approval.
const CommitmentType = "hsulab.mesh-commitment/1"

// Commitment is the actual JCS signing input for a salted machine policy.
type Commitment struct {
	Type       string `json:"type"`
	CardHash   string `json:"cardHash"`
	PolicyHash string `json:"policyHash"`
}

// CardProof deliberately omits chain proofs. A machine enrollment link can
// contain an entire past policy, even when it appears in an otherwise valid
// signing chain. A verifier needs independent pins for the signing keys.
type CardProof struct {
	Card       Card                `json:"card"`
	PolicyHash string              `json:"policyHash"`
	Signatures []policy.Signature  `json:"signatures"`
	Chains     []policy.ChainProof `json:"chains,omitempty"`
}

var errCommitment = errors.New("invalid mesh policy commitment")

func validDigest(value string) bool {
	raw, err := policy.DecodeBase64URL(value)
	return err == nil && len(raw) == sha256.Size && policy.EncodeBase64URL(raw) == value
}

func commitment(card Card, hash string) (Commitment, error) {
	if card.Type != CardType || card.Machine == "" || !ValidEnrollment(card.Enrollment) || !validDigest(hash) {
		return Commitment{}, errCommitment
	}
	raw, err := jcs.Marshal(card)
	if err != nil {
		return Commitment{}, err
	}
	return Commitment{Type: CommitmentType, CardHash: policy.HashBase64URL(raw), PolicyHash: hash}, nil
}

// CommitmentFor computes the signing input, retaining the full salted policy
// hash as the chain head. The signing client supplies 32 fresh random bytes in
// Salt, encoded as unpadded base64url, before calling this function.
func CommitmentFor(p Policy) (Commitment, error) {
	raw, err := jcs.Marshal(p)
	if err != nil {
		return Commitment{}, err
	}
	return policyCommitment(p, raw)
}

func policyCommitment(p Policy, raw []byte) (Commitment, error) {
	if p.Type != PolicyType || p.Enrollment == nil || !validDigest(p.Salt) {
		return Commitment{}, errCommitment
	}
	return commitment(Card{Type: CardType, Machine: p.Machine, Enrollment: *p.Enrollment}, policy.HashBase64URL(raw))
}

// decodePolicy performs no authorization. A strict round trip prevents fields
// lost by typed decoding from escaping the hash checked by the signer.
func decodePolicy(env policy.Envelope) (Policy, []byte, error) {
	var p Policy
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return Policy{}, nil, errCommitment
	}
	if p.Salt == "" {
		// openDurable performs its own canonical round trip. Unsalted
		// documents cannot be projected by policyCommitment.
		return p, raw, nil
	}
	encoded, err := jcs.Marshal(p)
	if err != nil || !bytes.Equal(encoded, raw) || policy.EncodeBase64URL(raw) != env.Payload {
		return Policy{}, nil, errCommitment
	}
	return p, raw, nil
}

func verifyCommitment(c Commitment, env policy.Envelope, a identity.Authority) error {
	raw, err := jcs.Marshal(c)
	if err != nil {
		return err
	}
	for _, sig := range env.Signatures {
		if _, bad := a.Revoked[sig.KeyID]; bad {
			return errCommitment
		}
	}
	// Change the local copy only. The caller stores and hashes the full policy.
	env.Payload = policy.EncodeBase64URL(raw)
	_, _, err = openDurable[Commitment](env, a)
	return err
}

func openPolicy(env policy.Envelope, human identity.Authority) (Policy, string, error) {
	p, raw, err := decodePolicy(env)
	if err != nil {
		return Policy{}, "", err
	}
	if p.Salt == "" {
		return openDurable[Policy](env, human)
	}
	c, err := policyCommitment(p, raw)
	if err != nil {
		return Policy{}, "", err
	}
	if err = verifyCommitment(c, env, human); err != nil {
		return Policy{}, "", err
	}
	return p, c.PolicyHash, nil
}

// ExtractCardProof projects a previously verified, salted policy envelope.
// This is serialization, not verification. The recipient must call VerifyCardProof.
func ExtractCardProof(env policy.Envelope) (CardProof, error) {
	p, raw, err := decodePolicy(env)
	if err != nil {
		return CardProof{}, err
	}
	c, err := policyCommitment(p, raw)
	if err != nil {
		return CardProof{}, err
	}
	if len(env.Signatures) == 0 {
		return CardProof{}, errCommitment
	}
	proof := CardProof{Card: Card{Type: CardType, Machine: p.Machine, Enrollment: *p.Enrollment}, PolicyHash: c.PolicyHash, Signatures: slices.Clone(env.Signatures)}
	for i, sig := range proof.Signatures {
		switch sig.Type {
		case policy.KeyTypeEd25519:
			// These fields are unauthenticated on an Ed25519 signature.
			proof.Signatures[i].AuthenticatorData = ""
			proof.Signatures[i].ClientDataJSON = ""
		case policy.KeyTypeWebAuthn:
		default:
			return CardProof{}, errCommitment
		}
	}
	return proof, nil
}

// VerifyCardProof checks the exact projected enrollment and private policy
// digest against the owner's independently authenticated signing keys.
func VerifyCardProof(proof CardProof, owner identity.Authority, machine string, pin policy.PinnedKey) (Card, error) {
	card := proof.Card
	if len(proof.Chains) != 0 || len(owner.Chains) != 0 || len(owner.Keys) == 0 || !machinePin(pin) || card.Machine != machine || card.Enrollment.KeyID != pin.ID {
		return Card{}, errCommitment
	}
	c, err := commitment(card, proof.PolicyHash)
	if err != nil {
		return Card{}, err
	}
	if err = verifyCommitment(c, policy.Envelope{Signatures: proof.Signatures}, owner); err != nil {
		return Card{}, err
	}
	return card, nil
}
