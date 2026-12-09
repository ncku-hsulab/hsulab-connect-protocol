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
			Name            string          `json:"name"`
			Now             string          `json:"now"`
			Verifier        json.RawMessage `json:"verifier"`
			Genesis         string          `json:"genesisHash"`
			ChainRevoked    json.RawMessage `json:"chainRevoked"`
			RosterRevokedAt json.RawMessage `json:"rosterRevokedAt"`
			Envs            json.RawMessage `json:"envelopes"`
			Expect          struct {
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
		chainRevoked := c.ChainRevoked
		if len(chainRevoked) == 0 {
			chainRevoked = json.RawMessage("[]")
		}
		rosterRevokedAt := c.RosterRevokedAt
		if len(rosterRevokedAt) == 0 {
			rosterRevokedAt = json.RawMessage("{}")
		}
		req, _ := json.Marshal(map[string]any{
			"genesisHash": c.Genesis, "versions": c.Envs,
			"chainRevoked": chainRevoked, "rosterRevokedAt": rosterRevokedAt,
			"rpId": v.RPID, "origins": v.Origins, "now": c.Now,
		})
		got := run(bytes.NewReader(req))
		if got.OK != c.Expect.Accept || got.Code != c.Expect.Reject || got.Hash != c.Expect.Hash {
			t.Errorf("%s: got ok=%v code=%s hash=%s (%s), want %+v", c.Name, got.OK, got.Code, got.Hash, got.Message, c.Expect)
		}
	}
}

// TestRequestInvalid checks that malformed and unknown-field requests are refused, including the retired "revoked"
// field, which no longer means anything.
func TestRequestInvalid(t *testing.T) {
	for _, in := range []string{
		`{}`,
		`not json`,
		`{"genesisHash":"x","extra":1}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"now":"2026-12-09T12:00:00Z","revoked":[]}`,
	} {
		if got := run(strings.NewReader(in)); got.OK || got.Code != "request_invalid" {
			t.Errorf("%s: %+v", in, got)
		}
	}
}
