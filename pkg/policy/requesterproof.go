package policy

import (
	"encoding/json"
)

// MaxRequesterProof bounds the JSON bytes of a requester proof: at most MaxChainLinks link envelopes, plus a
// delegation and a terminal key. It is sized for MaxChainLinks passkey-rooted links of about 1.5 KB each.
const MaxRequesterProof = 2 << 20

// RequesterProof is what a requester sends after the StreamHeader of a data stream so the target can prove
// who is asking (PROTOCOL.md 12.8). It has one wire form, a JSON object with no version field:
//
//	{"links": [envelope, ...], "delegation": envelope, "terminal": envelope}
//
// Links is the device-link chain from the root to the requesting device, 1 to MaxChainLinks envelopes, and
// is always present. Terminal is the hsulab.terminal-key/1 envelope: a browser terminal sends it, a device
// (CLI key or machine) omits it. Delegation is the hsulab.session-key/1 envelope, present only with Terminal
// and only when a session key signed the terminal key. Terminal and Delegation carry no chains.
type RequesterProof struct {
	Links      []Envelope
	Delegation *Envelope
	Terminal   *Envelope
}

// requesterProofWire is the wire object. Field order is the wire order.
type requesterProofWire struct {
	Links      []Envelope `json:"links"`
	Delegation *Envelope  `json:"delegation,omitempty"`
	Terminal   *Envelope  `json:"terminal,omitempty"`
}

// MarshalRequesterProof returns the wire object of p after checking it as ParseRequesterProof does.
func MarshalRequesterProof(p RequesterProof) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(requesterProofWire(p))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxRequesterProof {
		return nil, fail(CodeRequesterProofInvalid, "requester proof of %d bytes exceeds %d", len(data), MaxRequesterProof)
	}
	return data, nil
}

// ParseRequesterProof decodes the wire object. Anything that is not an object, unknown members, trailing
// data, missing or null links, an empty or oversized link list, an explicit null terminal or delegation, a
// delegation without a terminal key, chains on the terminal key or delegation, and anything over
// MaxRequesterProof bytes are refused. It checks shape only; the target verifies the signatures.
func ParseRequesterProof(data []byte) (RequesterProof, error) {
	if len(data) > MaxRequesterProof {
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "requester proof of %d bytes exceeds %d", len(data), MaxRequesterProof)
	}
	// Raw members tell an absent terminal or delegation from an explicit null, which is refused.
	var w struct {
		Links      *[]Envelope     `json:"links"`
		Delegation json.RawMessage `json:"delegation"`
		Terminal   json.RawMessage `json:"terminal"`
	}
	if err := decodeStrict(data, &w); err != nil {
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "requester proof: %v", err)
	}
	if w.Links == nil {
		return RequesterProof{}, fail(CodeRequesterProofInvalid, "a requester proof has links")
	}
	p := RequesterProof{Links: *w.Links}
	var err error
	if p.Terminal, err = optionalEnvelope(w.Terminal, "terminal"); err != nil {
		return RequesterProof{}, err
	}
	if p.Delegation, err = optionalEnvelope(w.Delegation, "delegation"); err != nil {
		return RequesterProof{}, err
	}
	if err := p.check(); err != nil {
		return RequesterProof{}, err
	}
	return p, nil
}

// optionalEnvelope decodes a present member strictly; an absent member is nil, an explicit null is refused.
func optionalEnvelope(raw json.RawMessage, name string) (*Envelope, error) {
	if raw == nil {
		return nil, nil //nolint:nilnil // absent member
	}
	var env *Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fail(CodeRequesterProofInvalid, "requester proof %s: %v", name, err)
	}
	if env == nil {
		return nil, fail(CodeRequesterProofInvalid, "requester proof %s is null; omit it instead", name)
	}
	return env, nil
}

func (p RequesterProof) check() error {
	if len(p.Links) == 0 || len(p.Links) > MaxChainLinks {
		return fail(CodeRequesterProofInvalid, "a requester proof has 1 to %d links", MaxChainLinks)
	}
	if p.Delegation != nil && p.Terminal == nil {
		return fail(CodeRequesterProofInvalid, "a delegation travels only with a terminal key")
	}
	if (p.Terminal != nil && len(p.Terminal.Chains) > 0) || (p.Delegation != nil && len(p.Delegation.Chains) > 0) {
		return fail(CodeRequesterProofInvalid, "the terminal key and delegation carry no chains")
	}
	return nil
}
