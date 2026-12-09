package policy_test

import (
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestAdminRosterVectors runs testdata/vectors/admin-roster.json (hsulab.admin-roster/1). Each case replays its
// envelopes in order from the pinned genesis hash. A reject code is the first failure of that replay; an accepted
// case must end at the expected version, hash and administrator list.
func TestAdminRosterVectors(t *testing.T) {
	var file struct {
		Format string `json:"format"`
		Suite  string `json:"suite"`
		Cases  []struct {
			Name            string             `json:"name"`
			Now             string             `json:"now"`
			Verifier        vectorVerifier     `json:"verifier"`
			GenesisHash     string             `json:"genesisHash"`
			ChainRevoked    []revokedKeyVector `json:"chainRevoked"`
			RosterRevokedAt map[string]uint64  `json:"rosterRevokedAt"`
			Envelopes       []policy.Envelope  `json:"envelopes"`
			Expect          struct {
				Accept   bool                 `json:"accept"`
				Reject   string               `json:"reject"`
				Version  uint64               `json:"version"`
				HeadHash string               `json:"headHash"`
				Admins   []policy.SignerChain `json:"admins"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "admin-roster.json", &file)
	if file.Suite != "admin-roster" {
		t.Fatalf("suite %q", file.Suite)
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			chainRevoked := map[string]policy.RevokedKey{}
			for _, r := range c.ChainRevoked {
				chainRevoked[r.KeyID] = policy.RevokedKey{ChainSeq: r.RevokedAtChainSeq, HeadHash: r.RevokedAtHeadHash}
			}
			state, err := v.VerifyRosterChain(c.GenesisHash, c.Envelopes, chainRevoked, c.RosterRevokedAt, parseNow(t, c.Now))
			if !c.Expect.Accept {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if state.Version != c.Expect.Version || state.Hash != c.Expect.HeadHash {
				t.Fatalf("state version %d hash %s, want %d %s", state.Version, state.Hash, c.Expect.Version, c.Expect.HeadHash)
			}
			if !slices.Equal(state.Admins, c.Expect.Admins) {
				t.Fatalf("admins %+v, want %+v", state.Admins, c.Expect.Admins)
			}
		})
	}
}

// TestRosterHashIsLinkHeadHash checks that a roster hash uses the chain head scheme, and that the genesis vector
// hashes to its pin.
func TestRosterHashIsLinkHeadHash(t *testing.T) {
	var file struct {
		Cases []struct {
			GenesisHash string            `json:"genesisHash"`
			Envelopes   []policy.Envelope `json:"envelopes"`
		} `json:"cases"`
	}
	loadVectors(t, "admin-roster.json", &file)
	env := file.Cases[0].Envelopes[0]
	fromRoster, err := policy.RosterHash(env)
	if err != nil {
		t.Fatal(err)
	}
	fromChain, err := policy.LinkHeadHash(env)
	if err != nil {
		t.Fatal(err)
	}
	if fromRoster != fromChain || fromRoster != file.Cases[0].GenesisHash {
		t.Fatalf("roster hash %s, chain head %s, pin %s", fromRoster, fromChain, file.Cases[0].GenesisHash)
	}
}

// TestRosterGuards checks the two calls that have no roster state to check against: an empty run of envelopes, and a
// later version with no genesis accepted before it.
func TestRosterGuards(t *testing.T) {
	v := policy.Verifier{}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	_, err := v.VerifyRosterChain("sha256:", nil, nil, nil, now)
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("empty chain: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
	_, err = v.AcceptRoster(policy.RosterState{}, policy.Envelope{}, nil, nil, now)
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("no genesis: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
}

// TestRosterStateIsAdmin checks that membership needs both the user and the pinned root key.
func TestRosterStateIsAdmin(t *testing.T) {
	var file struct {
		Cases []struct {
			GenesisHash string            `json:"genesisHash"`
			Envelopes   []policy.Envelope `json:"envelopes"`
		} `json:"cases"`
	}
	loadVectors(t, "admin-roster.json", &file)
	state, err := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.VerifyRosterChain(
		file.Cases[0].GenesisHash, file.Cases[0].Envelopes, nil, nil, parseNow(t, "2026-12-09T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Admins[0]
	if !state.IsAdmin(admin.UserID, admin.RootKeyID) {
		t.Fatalf("listed administrator %+v is not an admin", admin)
	}
	if state.IsAdmin(admin.UserID, policy.KeyIDFor([]byte("not its root"))) {
		t.Fatal("a user with another root is an admin")
	}
	if state.IsAdmin("00000000-0000-4000-8000-000000000000", admin.RootKeyID) {
		t.Fatal("an unlisted user is an admin")
	}
}

// TestRosterChainRevokedWithoutPositionFailsClosed: a signer key that is chain-revoked but has no roster position
// counts as revoked before any roster, so a server that forgets rosterRevokedAt cannot keep a revoked key signing.
func TestRosterChainRevokedWithoutPositionFailsClosed(t *testing.T) {
	var file struct {
		Cases []struct {
			GenesisHash string            `json:"genesisHash"`
			Envelopes   []policy.Envelope `json:"envelopes"`
		} `json:"cases"`
	}
	loadVectors(t, "admin-roster.json", &file)
	c := file.Cases[0]
	signer := c.Envelopes[0].Signatures[0].KeyID
	chainRevoked := map[string]policy.RevokedKey{signer: {ChainSeq: 1, HeadHash: "x"}}
	_, err := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.VerifyRosterChain(
		c.GenesisHash, c.Envelopes, chainRevoked, nil, parseNow(t, "2026-12-09T12:00:00Z"))
	if err == nil {
		t.Fatal("a chain-revoked signer without a roster position was accepted")
	}
}
