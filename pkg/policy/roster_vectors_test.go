package policy_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// rosterVectorFile is testdata/vectors/admin-roster.json (hsulab.admin-roster/1 and hsulab.key-revocation/1).
type rosterVectorFile struct {
	Format  string `json:"format"`
	Suite   string `json:"suite"`
	Genesis struct {
		Hash     string          `json:"hash"`
		Envelope policy.Envelope `json:"envelope"`
	} `json:"genesis"`
	Cases []struct {
		Name          string                    `json:"name"`
		Verifier      vectorVerifier            `json:"verifier"`
		GenesisHash   string                    `json:"genesisHash"`
		Envelopes     []policy.Envelope         `json:"envelopes"`
		Revocations   []policy.Envelope         `json:"revocations"`
		LegacyRevoked []policy.LegacyRevocation `json:"legacyRevoked"`
		Expect        rosterVectorExpect        `json:"expect"`
	} `json:"cases"`
	Revocations []struct {
		Name     string             `json:"name"`
		Envelope policy.Envelope    `json:"envelope"`
		Expect   rosterVectorExpect `json:"expect"`
	} `json:"revocations"`
}

type rosterVectorExpect struct {
	Accept    bool                 `json:"accept"`
	Reject    string               `json:"reject"`
	Version   uint64               `json:"version"`
	HeadHash  string               `json:"headHash"`
	Admins    []policy.SignerChain `json:"admins"`
	RevokedAt map[string]uint64    `json:"revokedAt"`
	Rejected  []struct {
		Index int    `json:"index"`
		Code  string `json:"code"`
	} `json:"rejected"`
}

func loadRosterVectors(t *testing.T) rosterVectorFile {
	t.Helper()
	var file rosterVectorFile
	loadVectors(t, "admin-roster.json", &file)
	if file.Suite != "admin-roster" {
		t.Fatalf("suite %q", file.Suite)
	}
	return file
}

// TestAdminRosterVectors runs every case through ResolveRoster, the single entry point: the roster and its revocations
// are replayed in one pass. A reject code is the first failing roster version. Accepted cases also check the resolved
// roster positions and the revocation documents that were not counted.
func TestAdminRosterVectors(t *testing.T) {
	file := loadRosterVectors(t)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			state, set, err := v.ResolveRoster(c.GenesisHash, c.Envelopes, c.Revocations, c.LegacyRevoked)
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
			if got := set.RosterRevokedAt(); !maps.Equal(got, c.Expect.RevokedAt) {
				t.Fatalf("revokedAt %v, want %v", got, c.Expect.RevokedAt)
			}
			var rejected []policy.RejectedRevocation
			for _, r := range c.Expect.Rejected {
				rejected = append(rejected, policy.RejectedRevocation{Index: r.Index, Code: r.Code})
			}
			got := set.Rejected()
			if len(got) != len(rejected) {
				t.Fatalf("rejected %+v, want %+v", got, rejected)
			}
			for i := range got {
				if got[i].Index != rejected[i].Index || got[i].Code != rejected[i].Code {
					t.Fatalf("rejected %+v, want %+v", got, rejected)
				}
			}
		})
	}
}

// TestKeyRevocationVectors checks each revocation document on its own with VerifyKeyRevocation, against the genesis
// state (roster version 1).
func TestKeyRevocationVectors(t *testing.T) {
	file := loadRosterVectors(t)
	v := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}
	state, err := v.AcceptGenesisRoster(file.Genesis.Envelope, file.Genesis.Hash, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Revocations {
		t.Run(c.Name, func(t *testing.T) {
			_, err := v.VerifyKeyRevocation(c.Envelope, state)
			if !c.Expect.Accept {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

// TestRosterHashIsLinkHeadHash checks that a roster hash uses the chain head scheme, and that the genesis vector
// hashes to its pin.
func TestRosterHashIsLinkHeadHash(t *testing.T) {
	file := loadRosterVectors(t)
	fromRoster, err := policy.RosterHash(file.Genesis.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	fromChain, err := policy.LinkHeadHash(file.Genesis.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if fromRoster != fromChain || fromRoster != file.Genesis.Hash {
		t.Fatalf("roster hash %s, chain head %s, pin %s", fromRoster, fromChain, file.Genesis.Hash)
	}
}

// TestRosterGuards checks the calls that have no roster to check against: an empty roster, a later version with no
// genesis accepted before it, and a malformed legacy entry.
func TestRosterGuards(t *testing.T) {
	v := policy.Verifier{}
	_, _, err := v.ResolveRoster("sha256:", nil, nil, nil)
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("empty chain: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
	_, err = v.AcceptRoster(policy.RosterState{}, policy.Envelope{}, nil, nil)
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("no genesis: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
	file := loadRosterVectors(t)
	_, _, err = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.ResolveRoster(
		file.Genesis.Hash, []policy.Envelope{file.Genesis.Envelope}, nil, []policy.LegacyRevocation{policy.Legacy("not a key", 0, "x")})
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("malformed legacy: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
}

// TestRosterStateIsAdmin checks that membership needs both the user and the pinned root key.
func TestRosterStateIsAdmin(t *testing.T) {
	file := loadRosterVectors(t)
	state, _, err := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.ResolveRoster(
		file.Genesis.Hash, []policy.Envelope{file.Genesis.Envelope}, nil, nil)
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
// counts as revoked before any roster, so a server that forgets the roster position cannot keep a revoked key signing.
// ResolveRoster always sets both positions from one document, so this is checked on AcceptGenesisRoster directly.
func TestRosterChainRevokedWithoutPositionFailsClosed(t *testing.T) {
	file := loadRosterVectors(t)
	signer := file.Genesis.Envelope.Signatures[0].KeyID
	chainRevoked := map[string]policy.RevokedKey{signer: {ChainSeq: 1, HeadHash: "x"}}
	_, err := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.AcceptGenesisRoster(
		file.Genesis.Envelope, file.Genesis.Hash, chainRevoked, nil)
	if got := policy.CodeOf(err); got != policy.CodeSignerRevoked {
		t.Fatalf("chain-revoked signer without a roster position: code %q, want %q", got, policy.CodeSignerRevoked)
	}
}
