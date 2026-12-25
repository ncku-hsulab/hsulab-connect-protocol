// Package identity verifies Connect 2 documents with the existing pinned-key and JCS implementation.
package identity

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Authority holds the currently authorized keys selected by the caller from local trust state.
// Never populate Keys from the document being verified. Give either Keys, which the caller has already checked, or
// Chains with the Revoked keys of their owners.
type Authority struct {
	Verifier policy.Verifier
	Keys     []policy.PinnedKey
	Chains   []policy.SignerChain
	Revoked  policy.Revocations
}

// Open verifies before decoding. A typed round trip also rejects case folding, unknown
// fields, implicit null values and alternate representations of a typed value.
func Open[T any](env policy.Envelope, a Authority) (T, string, error) {
	var zero, doc T
	var raw []byte
	var err error
	// A key without a chain has no owner, so no revocation can be matched to it.
	if len(a.Keys) != 0 && (len(a.Chains) != 0 || len(a.Revoked) != 0) {
		return zero, "", errors.New("ambiguous signer authority")
	}
	if len(a.Chains) > 0 {
		raw, err = a.Verifier.VerifySigners(env, a.Chains, a.Revoked)
	} else {
		raw, err = a.Verifier.VerifyEnvelope(env, a.Keys)
	}
	if err != nil {
		return zero, "", err
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return zero, "", err
	}
	encoded, err := jcs.Marshal(doc)
	if err != nil || !bytes.Equal(encoded, raw) {
		return zero, "", errors.New("noncanonical document shape")
	}
	return doc, policy.HashBase64URL(raw), nil
}
