package policy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
)

func TestParseTerminalKeyRules(t *testing.T) {
	_, pin := testKey(t, 7)
	noise := bytes.Repeat([]byte{9}, 32)
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	doc := func(mutate func(*TerminalKeyDoc)) []byte {
		d := TerminalKeyDoc{
			Type: TypeTerminalKey, UserID: "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60", MachineID: "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10",
			PublicKey: EncodeBase64URL(pin.Public), KeyID: pin.ID, NoiseKey: EncodeBase64URL(noise), NoiseKeyID: KeyIDFor(noise),
			Label: "終端機", Nonce: EncodeBase64URL(make([]byte, 16)), IssuedAt: NewTimestamp(at), ExpiresAt: NewTimestamp(at.Add(MaxTerminalKeyLifetime)),
		}
		if mutate != nil {
			mutate(&d)
		}
		raw, _ := jcs.Marshal(d)
		return raw
	}
	if _, key, nk, err := ParseTerminalKey(doc(nil)); err != nil || key.ID != pin.ID || !bytes.Equal(nk, noise) {
		t.Fatalf("valid document refused: %v", err)
	}
	for name, mutate := range map[string]func(*TerminalKeyDoc){
		"longer than 8 hours":     func(d *TerminalKeyDoc) { d.ExpiresAt = NewTimestamp(at.Add(MaxTerminalKeyLifetime + time.Second)) },
		"keyId of another key":    func(d *TerminalKeyDoc) { d.KeyID = KeyIDFor([]byte("other")) },
		"noiseKeyId of another":   func(d *TerminalKeyDoc) { d.NoiseKeyID = pin.ID },
		"short noise key":         func(d *TerminalKeyDoc) { d.NoiseKey = EncodeBase64URL(noise[:31]) },
		"short public key":        func(d *TerminalKeyDoc) { d.PublicKey = EncodeBase64URL(pin.Public[:31]) },
		"noise equals public key": func(d *TerminalKeyDoc) { d.NoiseKey, d.NoiseKeyID = d.PublicKey, d.KeyID },
		"empty label":             func(d *TerminalKeyDoc) { d.Label = "" },
		"control character":       func(d *TerminalKeyDoc) { d.Label = "a\u202eb" },
		"short nonce":             func(d *TerminalKeyDoc) { d.Nonce = EncodeBase64URL(make([]byte, 15)) },
		"long nonce":              func(d *TerminalKeyDoc) { d.Nonce = EncodeBase64URL(make([]byte, 65)) },
		"expires at issue":        func(d *TerminalKeyDoc) { d.ExpiresAt = d.IssuedAt },
		"user not a UUID":         func(d *TerminalKeyDoc) { d.UserID = "alice" },
		"machine not a UUID":      func(d *TerminalKeyDoc) { d.MachineID = strings.ToUpper(d.MachineID) },
		"other type":              func(d *TerminalKeyDoc) { d.Type = TypeSessionKey },
		"all-zero noise key": func(d *TerminalKeyDoc) {
			z := make([]byte, 32)
			d.NoiseKey, d.NoiseKeyID = EncodeBase64URL(z), KeyIDFor(z)
		},
		"low-order noise key": func(d *TerminalKeyDoc) {
			one := append([]byte{1}, make([]byte, 31)...)
			d.NoiseKey, d.NoiseKeyID = EncodeBase64URL(one), KeyIDFor(one)
		},
	} {
		if _, _, _, err := ParseTerminalKey(doc(mutate)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Members are exactly those of 12.8.
	var m map[string]any
	_ = json.Unmarshal(doc(nil), &m)
	m["machineName"] = "x"
	extra, _ := jcs.Marshal(m)
	if _, _, _, err := ParseTerminalKey(extra); CodeOf(err) != CodeTerminalKeyInvalid {
		t.Fatalf("unknown member: %v", err)
	}
	if !IsTerminalKeyPayload(doc(nil)) || IsTerminalKeyPayload([]byte(`{"type":"hsulab.session-key/1"}`)) {
		t.Fatal("IsTerminalKeyPayload")
	}
}

func TestTerminalKeyOpenWindow(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	k := TerminalKey{IssuedAt: at, ExpiresAt: at.Add(time.Hour)}
	for _, c := range []struct {
		now  time.Time
		code string
	}{
		{at, ""},
		{at.Add(TerminalOpenWindow - time.Second), ""},
		{at.Add(TerminalOpenWindow), CodeTerminalKeyClosed},
		{at.Add(time.Hour), CodeTerminalKeyExpired},
	} {
		if got := CodeOf(k.CanOpen(c.now)); got != c.code {
			t.Errorf("at %s: %q, want %q", c.now.Sub(at), got, c.code)
		}
	}
}

func TestRequesterProofForms(t *testing.T) {
	link := Envelope{Payload: "eyJhIjoxfQ", Signatures: []Signature{{Type: KeyTypeEd25519, KeyID: "sha256:ab", Signature: "c2ln"}}}
	terminal := Envelope{Payload: "eyJiIjoyfQ", Signatures: []Signature{{Type: KeyTypeWebAuthn, KeyID: "sha256:cd", Signature: "c2ln"}}}
	delegation := Envelope{Payload: "eyJjIjozfQ", Signatures: []Signature{{Type: KeyTypeWebAuthn, KeyID: "sha256:ef", Signature: "c2ln"}}}

	v1, err := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}})
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal([]Envelope{link})
	if !bytes.Equal(v1, legacy) {
		t.Fatalf("v1 is not the legacy array: %s", v1)
	}
	v2, err := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}, Delegation: &delegation, Terminal: &terminal})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(v2, []byte(`{"links":[`)) || !bytes.Contains(v2, []byte(`"delegation":{`)) || !bytes.Contains(v2, []byte(`"terminal":{`)) {
		t.Fatalf("v2 form: %s", v2)
	}
	noDelegation, _ := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}, Terminal: &terminal})
	if bytes.Contains(noDelegation, []byte("delegation")) {
		t.Fatalf("absent delegation is written: %s", noDelegation)
	}
	if _, err := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}, Delegation: &delegation}); err == nil {
		t.Fatal("a delegation without a terminal key was written")
	}

	for name, data := range map[string][]byte{"v1": v1, "v2": v2, "v2 without delegation": noDelegation} {
		p, err := ParseRequesterProof(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, _ := MarshalRequesterProof(p)
		if !bytes.Equal(back, data) {
			t.Fatalf("%s does not round-trip: %s", name, back)
		}
	}

	oversize := append(append([]byte(`[`), bytes.Repeat([]byte(" "), MaxRequesterProof)...), ']')
	for name, data := range map[string][]byte{
		"null":                    []byte(`null`),
		"string":                  []byte(`"x"`),
		"empty links":             []byte(`[]`),
		"trailing data":           append(append([]byte{}, v1...), []byte(` []`)...),
		"unknown member":          []byte(`{"links":[],"terminal":{"payload":"x","signatures":[]},"extra":1}`),
		"v2 without terminal":     []byte(`{"links":` + string(legacy) + `}`),
		"v2 null terminal":        []byte(`{"links":` + string(legacy) + `,"terminal":null}`),
		"v2 without links":        []byte(`{"terminal":{"payload":"x","signatures":[]}}`),
		"terminal with chains":    []byte(`{"links":` + string(legacy) + `,"terminal":{"payload":"x","signatures":[],"chains":[{"links":[]}]}}`),
		"unknown envelope member": []byte(`[{"payload":"x","signatures":[],"other":1}]`),
		"oversize":                oversize,
	} {
		if _, err := ParseRequesterProof(data); CodeOf(err) != CodeRequesterProofInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := make([]Envelope, MaxChainLinks+1)
	for i := range many {
		many[i] = link
	}
	tooMany, _ := json.Marshal(many)
	if _, err := ParseRequesterProof(tooMany); CodeOf(err) != CodeRequesterProofInvalid {
		t.Errorf("too many links: %v", err)
	}
}
