package policy

import (
	"bytes"
	"encoding/json"
)

// MaxRequesterProof bounds the JSON bytes of a requester proof: at most MaxChainLinks link envelopes, plus a
// delegation and a terminal key in v2. It is sized for MaxChainLinks passkey-rooted links of about 1.5 KB each.
const MaxRequesterProof = 2 << 20

// RequesterProof is what a requester sends after the StreamHeader of a data stream so the target can prove
// who is asking (PROTOCOL.md 12.8, "Requester proof v2").
//
//   - v1 (CLI devices and machines): the JSON array of Links, the device-link chain from the root to the
//     requesting device.
//   - v2 (browser terminals): {"links": [...], "delegation": envelope?, "terminal": envelope}, where terminal
//     is the hsulab.terminal-key/1 envelope and delegation the session-key/1 envelope when a session key
//     signed it.
type RequesterProof struct {
	Links      []Envelope
	Delegation *Envelope
	Terminal   *Envelope
}

// requesterProofV2 is the v2 wire object. Field order is the wire order.
type requesterProofV2 struct {
	Links      []Envelope `json:"links"`
	Delegation *Envelope  `json:"delegation,omitempty"`
	Terminal   *Envelope  `json:"terminal"`
}

// MarshalRequesterProof returns the v1 array when only Links is set, and the v2 object otherwise. The v1
// bytes are those hsulab-cli writes (encoding/json of the link slice).
func MarshalRequesterProof(p RequesterProof) ([]byte, error) {
	var (
		data []byte
		err  error
	)
	switch {
	case p.Terminal == nil && p.Delegation == nil:
		data, err = json.Marshal(p.Links)
	case p.Terminal == nil:
		return nil, fail(CodeRequesterProofInvalid, "a delegation travels only with a terminal key")
	default:
		data, err = json.Marshal(requesterProofV2(p))
	}
	if err != nil {
		return nil, err
	}
	if len(data) > MaxRequesterProof {
		return nil, fail(CodeRequesterProofInvalid, "requester proof of %d bytes exceeds %d", len(data), MaxRequesterProof)
	}
	return data, nil
}

// ParseRequesterProof decodes a v1 array or a v2 object. Unknown fields, trailing data, an empty or
// oversized link list, a v2 object without links or terminal, and anything over MaxRequesterProof bytes are
// refused. It checks shape only; the target verifies the signatures.
func ParseRequesterProof(data []byte) (RequesterProof, error) {
	if len(data) > MaxRequesterProof {
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "requester proof of %d bytes exceeds %d", len(data), MaxRequesterProof)
	}
	var p RequesterProof
	switch trimmed := bytes.TrimLeft(data, " \t\r\n"); {
	case len(trimmed) > 0 && trimmed[0] == '[':
		if err := decodeStrict(data, &p.Links); err != nil {
			return RequesterProof{}, fail(CodeRequesterProofInvalid, "v1 proof: %v", err)
		}
	case len(trimmed) > 0 && trimmed[0] == '{':
		var v2 struct {
			Links      *[]Envelope `json:"links"`
			Delegation *Envelope   `json:"delegation"`
			Terminal   *Envelope   `json:"terminal"`
		}
		if err := decodeStrict(data, &v2); err != nil {
			return RequesterProof{}, fail(CodeRequesterProofInvalid, "v2 proof: %v", err)
		}
		if v2.Links == nil || v2.Terminal == nil {
			return RequesterProof{}, fail(CodeRequesterProofInvalid, "a v2 proof has links and terminal")
		}
		if len(v2.Terminal.Chains) > 0 || (v2.Delegation != nil && len(v2.Delegation.Chains) > 0) {
			return RequesterProof{}, fail(CodeRequesterProofInvalid, "the terminal key and delegation carry no chains")
		}
		p = RequesterProof{Links: *v2.Links, Delegation: v2.Delegation, Terminal: v2.Terminal}
	default:
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "a requester proof is a JSON array or object")
	}
	if len(p.Links) == 0 || len(p.Links) > MaxChainLinks {
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "a requester proof has 1 to %d links", MaxChainLinks)
	}
	return p, nil
}
