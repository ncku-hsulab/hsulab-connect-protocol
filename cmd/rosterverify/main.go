// Command rosterverify verifies a hsulab.admin-roster/1 chain with the same verifier hsulabd and Connect use, so
// that a server written in another language (Portal, TypeScript) never reimplements it. It is built for WASI
// (GOOS=wasip1 GOARCH=wasm) and run once per check: it reads one JSON request on stdin and writes one JSON
// response on stdout. It has no network or file access.
//
// Request (unknown fields are refused):
//
//	{"genesisHash": "...", "versions": [Envelope, ...],
//	 "chainRevoked": [{"keyId", "revokedAtChainSeq", "revokedAtHeadHash"}],
//	 "rosterRevokedAt": {"<keyId>": n},
//	 "rpId": "portal.hsulab.net", "origins": ["https://portal.hsulab.net"], "now": "<RFC 3339>"}
//
// chainRevoked is the chain-position revocation of device keys, used to replay the chain proofs. rosterRevokedAt maps
// a signing key to the roster version that was current when it was revoked (0 = before any roster version). The
// verifier's result does not depend on "now" except for the upper bound on issuedAt; see policy.AcceptGenesisRoster.
//
// Response: {"ok": true, "version": n, "hash": "...", "admins": [{"userId", "chainRootKeyId"}]}
// or {"ok": false, "code": "<error code>", "message": "..."}.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type request struct {
	GenesisHash     string            `json:"genesisHash"`
	Versions        []policy.Envelope `json:"versions"`
	ChainRevoked    []revokedKey      `json:"chainRevoked"`
	RosterRevokedAt map[string]uint64 `json:"rosterRevokedAt"`
	RPID            string            `json:"rpId"`
	Origins         []string          `json:"origins"`
	Now             time.Time         `json:"now"`
}

// revokedKey is one revoked device key, in the shape the test vectors and Connect use.
type revokedKey struct {
	KeyID string `json:"keyId"`
	policy.RevokedKey
}

type response struct {
	OK      bool                 `json:"ok"`
	Version uint64               `json:"version,omitempty"`
	Hash    string               `json:"hash,omitempty"`
	Admins  []policy.SignerChain `json:"admins,omitempty"`
	Code    string               `json:"code,omitempty"`
	Message string               `json:"message,omitempty"`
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
	if req.GenesisHash == "" || req.RPID == "" || len(req.Origins) == 0 || req.Now.IsZero() {
		return response{Code: "request_invalid", Message: "genesisHash, rpId, origins and now are required"}
	}
	now := req.Now
	v := policy.Verifier{RPID: req.RPID, Origins: req.Origins, Now: func() time.Time { return now }}
	chainRevoked := make(map[string]policy.RevokedKey, len(req.ChainRevoked))
	for _, k := range req.ChainRevoked {
		chainRevoked[k.KeyID] = k.RevokedKey
	}
	state, err := v.VerifyRosterChain(req.GenesisHash, req.Versions, chainRevoked, req.RosterRevokedAt, now)
	if err != nil {
		code := "roster_invalid"
		var perr *policy.Error
		if errors.As(err, &perr) {
			code = perr.Code
		}
		return response{Code: code, Message: err.Error()}
	}
	return response{OK: true, Version: state.Version, Hash: state.Hash, Admins: state.Admins}
}
