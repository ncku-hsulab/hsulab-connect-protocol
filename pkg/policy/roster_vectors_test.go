package policy_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// rosterVectorFile is testdata/vectors/admin-roster.json (hsulab.admin-roster/1, hsulab.key-revocation/1).
type rosterVectorFile struct {
	Format string `json:"format"`
	// Now is the verifier clock for the revocation checks: delegation expiry is judged by it.
	Now     string `json:"now"`
	Suite   string `json:"suite"`
	Genesis struct {
		Hash     string          `json:"hash"`
		Envelope policy.Envelope `json:"envelope"`
	} `json:"genesis"`
	UserPins    []policy.SignerChain `json:"userPins"`
	RosterChain []policy.Envelope    `json:"rosterChain"`
	Cases       []struct {
		Name        string             `json:"name"`
		Verifier    vectorVerifier     `json:"verifier"`
		GenesisHash string             `json:"genesisHash"`
		Envelopes   []policy.Envelope  `json:"envelopes"`
		Expect      rosterVectorExpect `json:"expect"`
	} `json:"cases"`
	Revocations []struct {
		Name         string                 `json:"name"`
		RosterLength int                    `json:"rosterLength"`
		Now          string                 `json:"now"`
		Envelope     policy.Envelope        `json:"envelope"`
		Expect       revocationVectorExpect `json:"expect"`
	} `json:"revocations"`
	RevocationSets []struct {
		Name        string                      `json:"name"`
		Revocations []policy.Envelope           `json:"revocations"`
		Unsigned    []policy.UnsignedRevocation `json:"unsigned"`
		Expect      struct {
			ChainRevoked map[string]revokedAtVector `json:"chainRevoked"`
			Rejected     []rejectedVector           `json:"rejected"`
		} `json:"expect"`
	} `json:"revocationSets"`
}

type rosterVectorExpect struct {
	Accept         bool                   `json:"accept"`
	Reject         string                 `json:"reject"`
	Version        uint64                 `json:"version"`
	HeadHash       string                 `json:"headHash"`
	Admins         []policy.SignerChain   `json:"admins"`
	RevokedSigners []policy.RevokedSigner `json:"revokedSigners"`
}

type revocationVectorExpect struct {
	Accept bool   `json:"accept"`
	Reject string `json:"reject"`
}

type revokedAtVector struct {
	ChainSeq uint64 `json:"revokedAtChainSeq"`
	HeadHash string `json:"revokedAtHeadHash"`
}

type rejectedVector struct {
	Source string `json:"source"`
	Index  int    `json:"index"`
	Code   string `json:"code"`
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

// TestAdminRosterVectors replays every roster case with ResolveRoster, whose only inputs are the pinned genesis hash
// and the envelopes. A reject code is the first failing version.
func TestAdminRosterVectors(t *testing.T) {
	file := loadRosterVectors(t)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			state, err := v.ResolveRoster(c.GenesisHash, c.Envelopes)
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
			if !slices.Equal(state.RevokedSigners, c.Expect.RevokedSigners) {
				t.Fatalf("revokedSigners %+v, want %+v", state.RevokedSigners, c.Expect.RevokedSigners)
			}
		})
	}
}

// rosterVerifier returns the verifier of the roster vectors, with the file's clock. A case may set its own now.
func rosterVerifier(t *testing.T, now string) policy.Verifier {
	t.Helper()
	at := parseNow(t, now)
	return policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}, Now: func() time.Time { return at }}
}

// TestRevocationVectors checks each revocation document on its own. The roster state is the first rosterLength versions
// of rosterChain (the genesis when unset), with the history of those versions, and the pinned chains are userPins.
func TestRevocationVectors(t *testing.T) {
	file := loadRosterVectors(t)
	for _, c := range file.Revocations {
		t.Run(c.Name, func(t *testing.T) {
			v := rosterVerifier(t, file.Now)
			if c.Now != "" {
				v = rosterVerifier(t, c.Now)
			}
			n := max(c.RosterLength, 1)
			history, err := v.ResolveRosterHistory(file.Genesis.Hash, file.RosterChain[:n])
			if err != nil {
				t.Fatalf("roster state of length %d: %v", n, err)
			}
			_, err = v.VerifyKeyRevocation(c.Envelope, history[n-1], history, file.UserPins)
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

// TestRevocationSetVectors checks ResolveRevocations: the minimum position per key, and the documents refused.
func TestRevocationSetVectors(t *testing.T) {
	file := loadRosterVectors(t)
	v := rosterVerifier(t, file.Now)
	history, err := v.ResolveRosterHistory(file.Genesis.Hash, []policy.Envelope{file.Genesis.Envelope})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range file.RevocationSets {
		t.Run(c.Name, func(t *testing.T) {
			set := v.ResolveRevocations(history[0], history, file.UserPins, c.Revocations, c.Unsigned)
			want := map[string]policy.RevokedKey{}
			for id, at := range c.Expect.ChainRevoked {
				want[id] = policy.RevokedKey{ChainSeq: at.ChainSeq, HeadHash: at.HeadHash}
			}
			if got := set.ChainRevoked(); !maps.Equal(got, want) {
				t.Fatalf("chainRevoked %+v, want %+v", got, want)
			}
			got := set.Rejected()
			if len(got) != len(c.Expect.Rejected) {
				t.Fatalf("rejected %+v, want %+v", got, c.Expect.Rejected)
			}
			for i := range got {
				want := c.Expect.Rejected[i]
				if want.Source == "" {
					want.Source = policy.SourceSigned
				}
				if got[i].Source != want.Source || got[i].Index != want.Index || got[i].Code != want.Code {
					t.Fatalf("rejected %+v, want %+v", got, c.Expect.Rejected)
				}
			}
		})
	}
}

// TestSelfRevocationNeedsNoRoster checks that the self path reads no roster: an accepted self-path vector verifies with
// an empty roster state, while the admin path does not.
func TestSelfRevocationNeedsNoRoster(t *testing.T) {
	file := loadRosterVectors(t)
	v := rosterVerifier(t, file.Now)
	for _, c := range file.Revocations {
		if !c.Expect.Accept || c.Name != "accepted: a passkey of the chain revokes a device key (self path)" {
			continue
		}
		if _, err := v.VerifyKeyRevocation(c.Envelope, policy.RosterState{}, nil, file.UserPins); err != nil {
			t.Fatalf("self path with no roster: %v", err)
		}
		return
	}
	t.Fatal("no self-path vector in the file")
}

// TestRosterHashIsLinkHeadHash checks that a roster hash uses the chain head scheme, and that the genesis vector hashes
// to its pin.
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

// TestRosterGuards checks the calls that have no roster to check against: an empty roster, and a later version with no
// genesis accepted before it.
func TestRosterGuards(t *testing.T) {
	v := policy.Verifier{}
	_, err := v.ResolveRoster("sha256:", nil)
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("empty chain: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
	_, err = v.AcceptRoster(policy.RosterState{}, policy.Envelope{})
	if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
		t.Fatalf("no genesis: code %q, want %q", got, policy.CodeDocumentInvalid)
	}
}

// TestRosterStateIsAdmin checks that membership needs both the user and the pinned root key.
func TestRosterStateIsAdmin(t *testing.T) {
	file := loadRosterVectors(t)
	state, err := policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}.ResolveRoster(
		file.Genesis.Hash, []policy.Envelope{file.Genesis.Envelope})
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

// TestRevocationSetOrderIndependent checks that the merged positions do not depend on the order of the inputs, for every
// set vector, with the signed documents and the unsigned entries reversed.
func TestRevocationSetOrderIndependent(t *testing.T) {
	file := loadRosterVectors(t)
	v := rosterVerifier(t, file.Now)
	history, err := v.ResolveRosterHistory(file.Genesis.Hash, []policy.Envelope{file.Genesis.Envelope})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range file.RevocationSets {
		t.Run(c.Name, func(t *testing.T) {
			revs := slices.Clone(c.Revocations)
			slices.Reverse(revs)
			unsigned := slices.Clone(c.Unsigned)
			slices.Reverse(unsigned)
			forward := v.ResolveRevocations(history[0], history, file.UserPins, c.Revocations, c.Unsigned).ChainRevoked()
			reversed := v.ResolveRevocations(history[0], history, file.UserPins, revs, unsigned).ChainRevoked()
			if !maps.Equal(forward, reversed) {
				t.Fatalf("forward %+v, reversed %+v", forward, reversed)
			}
		})
	}
}

// TestTrustFirstRoster checks the trust-on-first-use entry point. A valid chain yields the hash of its version 1 and the
// same history ResolveRosterHistory gives with that hash; afterwards a chain with another genesis is refused. An empty
// chain, a first envelope that is not a genesis, and a broken link are refused with the code of the failing check.
func TestTrustFirstRoster(t *testing.T) {
	file := loadRosterVectors(t)
	v := rosterVerifier(t, file.Now)

	t.Run("valid chain", func(t *testing.T) {
		hash, history, err := v.TrustFirstRoster(file.RosterChain)
		if err != nil {
			t.Fatal(err)
		}
		if hash != file.Genesis.Hash {
			t.Fatalf("genesis hash %s, want %s", hash, file.Genesis.Hash)
		}
		if len(history) != len(file.RosterChain) || history[0].Version != 1 || history[0].Hash != hash {
			t.Fatalf("history %+v for %d envelopes", history, len(file.RosterChain))
		}
		again, err := v.ResolveRosterHistory(hash, file.RosterChain)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(history, again, func(a, b policy.RosterState) bool {
			return a.Version == b.Version && a.Hash == b.Hash && slices.Equal(a.Admins, b.Admins)
		}) {
			t.Fatal("history differs from ResolveRosterHistory with the recorded hash")
		}
		other := policy.HashBase64URL([]byte("another genesis"))
		if _, err := v.ResolveRoster(other, file.RosterChain); policy.CodeOf(err) != policy.CodeRosterPinMismatch {
			t.Fatalf("another genesis after trust: code %q (%v), want %q", policy.CodeOf(err), err, policy.CodeRosterPinMismatch)
		}
	})

	t.Run("empty chain", func(t *testing.T) {
		_, _, err := v.TrustFirstRoster(nil)
		if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
			t.Fatalf("code %q (%v), want %q", got, err, policy.CodeDocumentInvalid)
		}
	})

	t.Run("first envelope is not a genesis", func(t *testing.T) {
		_, _, err := v.TrustFirstRoster(file.RosterChain[1:])
		if got := policy.CodeOf(err); got != policy.CodeDocumentInvalid {
			t.Fatalf("code %q (%v), want %q", got, err, policy.CodeDocumentInvalid)
		}
	})

	t.Run("broken link", func(t *testing.T) {
		// Version 3 directly after the genesis skips version 2.
		_, _, err := v.TrustFirstRoster([]policy.Envelope{file.RosterChain[0], file.RosterChain[2]})
		if got := policy.CodeOf(err); got != policy.CodePolicyVersionGap {
			t.Fatalf("code %q (%v), want %q", got, err, policy.CodePolicyVersionGap)
		}
	})
}
