// Command rosterverify verifies a hsulab.admin-roster/1 chain with the same verifier hsulabd and Connect use, so that a
// server written in another language (Portal, TypeScript) never reimplements it. It is built for WASI
// (GOOS=wasip1 GOARCH=wasm) and run once per check: it reads one JSON request on stdin and writes one JSON response on
// stdout. It has no network or file access, and it reads no clock. The roster is self-contained, so the request names
// only the genesis hash the verifier recorded on first trust, the envelopes and the verifier's relying party.
//
// Request (unknown fields are refused):
//
//	{"genesisHash": "...", "versions": [Envelope, ...], "rpId": "portal.hsulab.net", "origins": ["https://portal.hsulab.net"]}
//
// Response: {"ok": true, "version": n, "hash": "...", "admins": [{"userId", "chainRootKeyId"}],
// "revokedSigners": [{"userId", "keyId", "revokedAtChainSeq", "revokedAtHeadHash"}]}
// or {"ok": false, "code": "<error code>", "message": "..."}.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type request struct {
	GenesisHash string            `json:"genesisHash"`
	Versions    []policy.Envelope `json:"versions"`
	RPID        string            `json:"rpId"`
	Origins     []string          `json:"origins"`
}

type response struct {
	OK             bool                   `json:"ok"`
	Version        uint64                 `json:"version,omitempty"`
	Hash           string                 `json:"hash,omitempty"`
	Admins         []policy.SignerChain   `json:"admins,omitempty"`
	RevokedSigners []policy.RevokedSigner `json:"revokedSigners,omitempty"`
	Code           string                 `json:"code,omitempty"`
	Message        string                 `json:"message,omitempty"`
}

func main() {
	_ = json.NewEncoder(os.Stdout).Encode(run(os.Stdin))
}

func run(in io.Reader) response {
	var req request
	dec := json.NewDecoder(io.LimitReader(in, 8<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return response{Code: "request_invalid", Message: err.Error()}
	}
	if req.GenesisHash == "" || req.RPID == "" || len(req.Origins) == 0 {
		return response{Code: "request_invalid", Message: "genesisHash, rpId and origins are required"}
	}
	v := policy.Verifier{RPID: req.RPID, Origins: req.Origins}
	state, err := v.ResolveRoster(req.GenesisHash, req.Versions)
	if err != nil {
		code := "roster_invalid"
		var perr *policy.Error
		if errors.As(err, &perr) {
			code = perr.Code
		}
		return response{Code: code, Message: err.Error()}
	}
	return response{OK: true, Version: state.Version, Hash: state.Hash, Admins: state.Admins, RevokedSigners: state.RevokedSigners}
}
