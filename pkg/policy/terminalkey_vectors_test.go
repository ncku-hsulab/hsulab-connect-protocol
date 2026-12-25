package policy_test

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestTerminalKeyVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name       string            `json:"name"`
			Now        string            `json:"now"`
			Verifier   vectorVerifier    `json:"verifier"`
			UserID     string            `json:"userId"`
			Links      []policy.Envelope `json:"links"`
			Envelope   policy.Envelope   `json:"envelope"`
			Delegation *policy.Envelope  `json:"delegation"`
			Expect     struct {
				Accept          bool   `json:"accept"`
				Reject          string `json:"reject"`
				KeyID           string `json:"keyId"`
				SignerKeyID     string `json:"signerKeyId"`
				DelegationKeyID string `json:"delegationKeyId"`
				Open            string `json:"open"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "terminal-key.json", &file)
	if len(file.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			now := parseNow(t, c.Now)
			_, chain, err := v.ReplayChain(c.Links, nil)
			if err != nil || chain.UserID != c.UserID {
				t.Fatalf("chain of %s: %v", chain.UserID, err)
			}
			key, err := v.VerifyTerminalKey(c.Envelope, chain, c.Delegation, now)
			if c.Expect.Reject != "" {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if key.Key.ID != c.Expect.KeyID || key.SignerKeyID != c.Expect.SignerKeyID || key.DelegationKeyID != c.Expect.DelegationKeyID {
				t.Fatalf("key %s signer %s delegation %s", key.Key.ID, key.SignerKeyID, key.DelegationKeyID)
			}
			if got := policy.CodeOf(key.CanOpen(now)); got != c.Expect.Open {
				t.Fatalf("open %q, want %q", got, c.Expect.Open)
			}
		})
	}
}
