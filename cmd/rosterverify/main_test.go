package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestVectors runs every admin-roster case through the command's request and response shape. Accepted cases also check
// the revokedSigners the response carries.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/admin-roster.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name     string          `json:"name"`
			Verifier json.RawMessage `json:"verifier"`
			Genesis  string          `json:"genesisHash"`
			Envs     json.RawMessage `json:"envelopes"`
			Expect   struct {
				Accept         bool                   `json:"accept"`
				Reject         string                 `json:"reject"`
				Hash           string                 `json:"headHash"`
				RevokedSigners []policy.RevokedSigner `json:"revokedSigners"`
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
		req, _ := json.Marshal(map[string]any{
			"genesisHash": c.Genesis, "versions": c.Envs, "rpId": v.RPID, "origins": v.Origins,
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
		if !slices.Equal(got.RevokedSigners, c.Expect.RevokedSigners) {
			t.Errorf("%s: revokedSigners %+v, want %+v", c.Name, got.RevokedSigners, c.Expect.RevokedSigners)
		}
	}
}

// TestRequestInvalid checks that malformed and unknown-field requests are refused. The request has no clock and no
// revocation input, so "now", "revocations" and "legacyRevoked" are unknown fields.
func TestRequestInvalid(t *testing.T) {
	for _, in := range []string{
		`{}`,
		`not json`,
		`{"genesisHash":"x","extra":1}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"now":"2026-12-09T12:00:00Z"}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"revocations":[]}`,
		`{"genesisHash":"x","rpId":"a","origins":["b"],"legacyRevoked":[]}`,
	} {
		if got := run(strings.NewReader(in)); got.OK || got.Code != "request_invalid" {
			t.Errorf("%s: %+v", in, got)
		}
	}
}
