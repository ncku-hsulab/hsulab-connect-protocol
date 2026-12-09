package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestVectors runs every admin-roster case through the command's request and response shape. Accepted cases also
// check the resolved positions in revokedAt.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/admin-roster.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name          string          `json:"name"`
			Verifier      json.RawMessage `json:"verifier"`
			Genesis       string          `json:"genesisHash"`
			Envs          json.RawMessage `json:"envelopes"`
			Revocations   json.RawMessage `json:"revocations"`
			LegacyRevoked json.RawMessage `json:"legacyRevoked"`
			Expect        struct {
				Accept    bool              `json:"accept"`
				Reject    string            `json:"reject"`
				Hash      string            `json:"headHash"`
				RevokedAt map[string]uint64 `json:"revokedAt"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		var v struct {
			RPID    string   `json:"rpId"`
			Origins []string `json:"origins"`
		}
		if err := json.Unmarshal(c.Verifier, &v); err != nil {
			t.Fatal(err)
		}
		revocations := c.Revocations
		if len(revocations) == 0 {
			revocations = json.RawMessage("[]")
		}
		legacy := c.LegacyRevoked
		if len(legacy) == 0 {
			legacy = json.RawMessage("[]")
		}
		req, _ := json.Marshal(map[string]any{
			"genesisHash": c.Genesis, "versions": c.Envs,
			"revocations": revocations, "legacyRevoked": legacy,
			"rpId": v.RPID, "origins": v.Origins,
		})
		got := run(bytes.NewReader(req))
		if got.OK != c.Expect.Accept || got.Code != c.Expect.Reject {
			t.Errorf("%s: got ok=%v code=%s (%s), want %+v", c.Name, got.OK, got.Code, got.Message, c.Expect)
			continue
		}
		if !got.OK {
			continue
		}
		if got.Hash != c.Expect.Hash {
			t.Errorf("%s: hash %s, want %s", c.Name, got.Hash, c.Expect.Hash)
		}
		if len(got.RevokedAt) != 0 || len(c.Expect.RevokedAt) != 0 {
			if !reflect.DeepEqual(got.RevokedAt, c.Expect.RevokedAt) {
				t.Errorf("%s: revokedAt %v, want %v", c.Name, got.RevokedAt, c.Expect.RevokedAt)
			}
		}
	}
}

// TestRequestInvalid checks that malformed and unknown-field requests are refused. The clock is not an input any more,
// so a "now" field is an unknown field, and so is the retired "revoked" field.
func TestRequestInvalid(t *testing.T) {
	for _, in := range []string{
		`{}`,
		`not json`,
		`{"genesisHash":"x","extra":1}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"revoked":[]}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"now":"2026-12-09T12:00:00Z"}`,
	} {
		if got := run(strings.NewReader(in)); got.OK || got.Code != "request_invalid" {
			t.Errorf("%s: %+v", in, got)
		}
	}
}
