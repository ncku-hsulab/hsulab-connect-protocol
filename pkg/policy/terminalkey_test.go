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
	links, _ := json.Marshal([]Envelope{link})
	env := `{"payload":"x","signatures":[]}`

	device, err := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"links":` + string(links) + `}`; string(device) != want {
		t.Fatalf("device proof: %s, want %s", device, want)
	}
	browser, err := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}, Delegation: &delegation, Terminal: &terminal})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(browser, []byte(`{"links":[`)) || !bytes.Contains(browser, []byte(`"delegation":{`)) || !bytes.Contains(browser, []byte(`"terminal":{`)) {
		t.Fatalf("browser proof: %s", browser)
	}
	noDelegation, _ := MarshalRequesterProof(RequesterProof{Links: []Envelope{link}, Terminal: &terminal})
	if bytes.Contains(noDelegation, []byte("delegation")) {
		t.Fatalf("absent delegation is written: %s", noDelegation)
	}
	chained := terminal
	chained.Chains = []ChainProof{{Links: []Envelope{link}}}
	for name, p := range map[string]RequesterProof{
		"delegation without terminal": {Links: []Envelope{link}, Delegation: &delegation},
		"no links":                    {Terminal: &terminal},
		"terminal with chains":        {Links: []Envelope{link}, Terminal: &chained},
	} {
		if _, err := MarshalRequesterProof(p); CodeOf(err) != CodeRequesterProofInvalid {
			t.Errorf("marshal %s: %v", name, err)
		}
	}

	for name, data := range map[string][]byte{"device": device, "browser": browser, "browser without delegation": noDelegation} {
		p, err := ParseRequesterProof(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, _ := MarshalRequesterProof(p)
		if !bytes.Equal(back, data) {
			t.Fatalf("%s does not round-trip: %s", name, back)
		}
	}

	oversize := append(append([]byte(`{"links":`+string(links)), bytes.Repeat([]byte(" "), MaxRequesterProof)...), '}')
	for name, data := range map[string][]byte{
		"null":                    []byte(`null`),
		"string":                  []byte(`"x"`),
		"old array form":          links,
		"empty array":             []byte(`[]`),
		"empty object":            []byte(`{}`),
		"empty links":             []byte(`{"links":[]}`),
		"null links":              []byte(`{"links":null}`),
		"version field":           []byte(`{"version":2,"links":` + string(links) + `}`),
		"trailing data":           append(append([]byte{}, device...), []byte(` {}`)...),
		"unknown member":          []byte(`{"links":` + string(links) + `,"extra":1}`),
		"key case":                []byte(`{"Links":` + string(links) + `}`),
		"null terminal":           []byte(`{"links":` + string(links) + `,"terminal":null}`),
		"null delegation":         []byte(`{"links":` + string(links) + `,"delegation":null,"terminal":` + env + `}`),
		"terminal not an object":  []byte(`{"links":` + string(links) + `,"terminal":[]}`),
		"delegation alone":        []byte(`{"links":` + string(links) + `,"delegation":` + env + `}`),
		"without links":           []byte(`{"terminal":` + env + `}`),
		"terminal with chains":    []byte(`{"links":` + string(links) + `,"terminal":{"payload":"x","signatures":[],"chains":[{"links":[]}]}}`),
		"delegation with chains":  []byte(`{"links":` + string(links) + `,"delegation":{"payload":"x","signatures":[],"chains":[{"links":[]}]},"terminal":` + env + `}`),
		"unknown envelope member": []byte(`{"links":[{"payload":"x","signatures":[],"other":1}]}`),
		"unknown terminal member": []byte(`{"links":` + string(links) + `,"terminal":{"payload":"x","signatures":[],"other":1}}`),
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
	tooMany, _ := json.Marshal(requesterProofWire{Links: many})
	if _, err := ParseRequesterProof(tooMany); CodeOf(err) != CodeRequesterProofInvalid {
		t.Errorf("too many links: %v", err)
	}
}

// FuzzParseRequesterProof checks that whatever ParseRequesterProof accepts marshals back and parses to the
// same proof, and that it refuses only with CodeRequesterProofInvalid.
func FuzzParseRequesterProof(f *testing.F) {
	for _, seed := range []string{
		`{"links":[{"payload":"eyJhIjoxfQ","signatures":[{"type":"ed25519","keyId":"sha256:ab","signature":"c2ln"}]}]}`,
		`{"links":[{"payload":"a","signatures":[]}],"delegation":{"payload":"b","signatures":[]},"terminal":{"payload":"c","signatures":[]}}`,
		`{"links":[{"payload":"a","signatures":[]}],"terminal":null}`,
		`[{"payload":"a","signatures":[]}]`,
		`{}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseRequesterProof(data)
		if err != nil {
			if CodeOf(err) != CodeRequesterProofInvalid {
				t.Fatalf("refused with %v", err)
			}
			return
		}
		out, err := MarshalRequesterProof(p)
		if err != nil {
			t.Fatalf("accepted proof does not marshal: %v", err)
		}
		again, err := ParseRequesterProof(out)
		if err != nil {
			t.Fatalf("marshaled proof does not parse: %v", err)
		}
		if back, _ := MarshalRequesterProof(again); !bytes.Equal(back, out) {
			t.Fatalf("not stable: %s vs %s", back, out)
		}
	})
}
