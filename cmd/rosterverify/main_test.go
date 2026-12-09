package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestVectors runs every admin-roster vector through the command's request and response shape.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/admin-roster.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name     string          `json:"name"`
			Now      string          `json:"now"`
			Verifier json.RawMessage `json:"verifier"`
			Genesis  string          `json:"genesisHash"`
			Revoked  json.RawMessage `json:"revokedDeviceKeys"`
			Envs     json.RawMessage `json:"envelopes"`
			Expect   struct {
				Accept bool   `json:"accept"`
				Reject string `json:"reject"`
				Hash   string `json:"headHash"`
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
		revoked := c.Revoked
		if len(revoked) == 0 {
			revoked = json.RawMessage("[]")
		}
		req, _ := json.Marshal(map[string]any{
			"genesisHash": c.Genesis, "versions": c.Envs, "revoked": revoked,
			"rpId": v.RPID, "origins": v.Origins, "now": c.Now,
		})
		got := run(bytes.NewReader(req))
		if got.OK != c.Expect.Accept || got.Code != c.Expect.Reject || got.Hash != c.Expect.Hash {
			t.Errorf("%s: got ok=%v code=%s hash=%s (%s), want %+v", c.Name, got.OK, got.Code, got.Hash, got.Message, c.Expect)
		}
	}
}

func TestRequestInvalid(t *testing.T) {
	for _, in := range []string{`{}`, `not json`, `{"genesisHash":"x","extra":1}`} {
		if got := run(strings.NewReader(in)); got.OK || got.Code != "request_invalid" {
			t.Errorf("%s: %+v", in, got)
		}
	}
}
