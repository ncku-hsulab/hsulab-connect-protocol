package policy_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// revocationVectorFile is testdata/vectors/key-revocation.json (hsulab.key-revocation/1).
type revocationVectorFile struct {
	Format string `json:"format"`
	Suite  string `json:"suite"`
	// Now is the verifier clock for the revocation checks: delegation expiry is judged by it.
	Now      string               `json:"now"`
	UserPins []policy.SignerChain `json:"userPins"`
	// Revocations are checked one by one; Admins is the administrator set the caller supplies.
	Revocations []struct {
		Name     string                 `json:"name"`
		Admins   []string               `json:"admins"`
		Now      string                 `json:"now"`
		Envelope policy.Envelope        `json:"envelope"`
		Expect   revocationVectorExpect `json:"expect"`
	} `json:"revocations"`
	RevocationSets []struct {
		Name        string                      `json:"name"`
		Admins      []string                    `json:"admins"`
		Revocations []policy.Envelope           `json:"revocations"`
		Unsigned    []policy.UnsignedRevocation `json:"unsigned"`
		Expect      struct {
			ChainRevoked map[string]revokedAtVector `json:"chainRevoked"`
			Rejected     []rejectedVector           `json:"rejected"`
		} `json:"expect"`
	} `json:"revocationSets"`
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

func loadRevocationVectors(t *testing.T) revocationVectorFile {
	t.Helper()
	var file revocationVectorFile
	loadVectors(t, "key-revocation.json", &file)
	if file.Suite != "key-revocation" {
		t.Fatalf("suite %q", file.Suite)
	}
	return file
}

// revocationVerifier returns the verifier of the revocation vectors, with the given clock.
func revocationVerifier(t *testing.T, now string) policy.Verifier {
	t.Helper()
	at := parseNow(t, now)
	return policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}, Now: func() time.Time { return at }}
}

// adminSet returns the administrator set of a vector: the user IDs it lists.
func adminSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// TestRevocationVectors checks each revocation document on its own, against the administrator set its case names.
func TestRevocationVectors(t *testing.T) {
	file := loadRevocationVectors(t)
	for _, c := range file.Revocations {
		t.Run(c.Name, func(t *testing.T) {
			now := file.Now
			if c.Now != "" {
				now = c.Now
			}
			v := revocationVerifier(t, now)
			_, err := v.VerifyKeyRevocation(c.Envelope, adminSet(c.Admins), file.UserPins)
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
	file := loadRevocationVectors(t)
	v := revocationVerifier(t, file.Now)
	for _, c := range file.RevocationSets {
		t.Run(c.Name, func(t *testing.T) {
			set := v.ResolveRevocations(adminSet(c.Admins), file.UserPins, c.Revocations, c.Unsigned)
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

// TestRevocationSetOrderIndependent checks that the merged positions do not depend on the order of the inputs, for every
// set vector, with the signed documents and the unsigned entries reversed.
func TestRevocationSetOrderIndependent(t *testing.T) {
	file := loadRevocationVectors(t)
	v := revocationVerifier(t, file.Now)
	for _, c := range file.RevocationSets {
		t.Run(c.Name, func(t *testing.T) {
			revs := slices.Clone(c.Revocations)
			slices.Reverse(revs)
			unsigned := slices.Clone(c.Unsigned)
			slices.Reverse(unsigned)
			admins := adminSet(c.Admins)
			forward := v.ResolveRevocations(admins, file.UserPins, c.Revocations, c.Unsigned).ChainRevoked()
			reversed := v.ResolveRevocations(admins, file.UserPins, revs, unsigned).ChainRevoked()
			if !maps.Equal(forward, reversed) {
				t.Fatalf("forward %+v, reversed %+v", forward, reversed)
			}
		})
	}
}

// TestAdministratorSetIsCallerSupplied checks that an administrator revocation is judged only by the set the caller
// passes: the same document is accepted with its administrator listed, and refused with none, or with another user.
func TestAdministratorSetIsCallerSupplied(t *testing.T) {
	file := loadRevocationVectors(t)
	v := revocationVerifier(t, file.Now)
	var env policy.Envelope
	var admins []string
	for _, c := range file.Revocations {
		if c.Name == "accepted: an administrator's Passkey revokes a key of another chain (admin path)" {
			env, admins = c.Envelope, c.Admins
		}
	}
	if env.Payload == "" {
		t.Fatal("no administrator-path vector in the file")
	}
	if _, err := v.VerifyKeyRevocation(env, adminSet(admins), file.UserPins); err != nil {
		t.Fatalf("listed administrator: %v", err)
	}
	for name, admins := range map[string]map[string]bool{
		"no set":            nil,
		"another user only": adminSet([]string{"00000000-0000-4000-8000-000000000000"}),
	} {
		if _, err := v.VerifyKeyRevocation(env, admins, file.UserPins); policy.CodeOf(err) != policy.CodeRevocationInvalid && policy.CodeOf(err) != policy.CodeSignerNotInPreviousSet {
			t.Fatalf("%s: code %q (%v), want a refusal", name, policy.CodeOf(err), err)
		}
	}
}

// TestSelfRevocationNeedsNoAdministrators checks that the self path reads no administrator set: an accepted self-path
// vector verifies with a nil set.
func TestSelfRevocationNeedsNoAdministrators(t *testing.T) {
	file := loadRevocationVectors(t)
	v := revocationVerifier(t, file.Now)
	for _, c := range file.Revocations {
		if !c.Expect.Accept || c.Name != "accepted: a passkey of the chain revokes a device key (self path)" {
			continue
		}
		if _, err := v.VerifyKeyRevocation(c.Envelope, nil, file.UserPins); err != nil {
			t.Fatalf("self path with no administrator set: %v", err)
		}
		return
	}
	t.Fatal("no self-path vector in the file")
}
