package core

import (
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const (
	otherMachineID = "99999999-2222-4333-8444-555555555555"
	otherUserID    = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a61"
)

func TestVerifyGenesis(t *testing.T) {
	f := newFixture(t)
	p, err := f.config("wss://connect.hsulab.net/v1/browser").parse()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyGenesis(p); err != nil {
		t.Fatalf("genesis of the target: %v", err)
	}

	other := newFixture(t)
	otherNoise, err := noiseKeyPair(t)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no trust anchors": func(c *Config) { c.TrustAnchors = nil },
		"anchor is another owner's": func(c *Config) {
			c.TrustAnchors = []string{policy.KeyIDFor(other.rootPub)}
		},
		"machine key is another key": func(c *Config) {
			c.MachinePublicKey = policy.EncodeBase64URL(other.machinePub)
			c.GenesisKeyID = policy.KeyIDFor(other.machinePub)
		},
		"genesisKeyId is another key": func(c *Config) { c.GenesisKeyID = policy.KeyIDFor(other.machinePub) },
		"noise key is another key": func(c *Config) {
			c.TargetNoiseKey = policy.EncodeBase64URL(otherNoise)
		},
		"genesis is not a bundle": func(c *Config) { c.Genesis = `{"type":"hsulab.machine-policy/1"}` },
		"genesis is empty":        func(c *Config) { c.Genesis = "" },
		"genesis signed by another key": func(c *Config) {
			c.Genesis = string(other.genesisBundle(t, nil))
		},
		"genesis payload changed after signing": func(c *Config) {
			c.Genesis = tamperPayload(t, c.Genesis)
		},
		"signature bytes changed": func(c *Config) {
			env, err := policy.DecodeEnvelope([]byte(c.Genesis))
			if err != nil {
				t.Fatal(err)
			}
			env.Signatures[0].Signature = policy.EncodeBase64URL(make([]byte, 64))
			out, err := env.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			c.Genesis = string(out)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := f.config("wss://connect.hsulab.net/v1/browser")
			mutate(&c)
			p, err := c.parse()
			if err != nil {
				t.Fatalf("config does not parse: %v", err)
			}
			err = verifyGenesis(p)
			if err == nil {
				t.Fatal("accepted")
			}
			t.Log(err)
		})
	}
	// The proof is bound to the machine ID in config (parse refuses a mismatch), so this case changes params
	// directly: a genesis for another machine, checked against this machine's ID.
	t.Run("machineId is another machine", func(t *testing.T) {
		p, err := f.config("wss://connect.hsulab.net/v1/browser").parse()
		if err != nil {
			t.Fatal(err)
		}
		p.machineID = otherMachineID
		if err := verifyGenesis(p); err == nil {
			t.Fatal("accepted")
		}
	})
}

// TestGenesisNamesItsSigners: a genesis that verifies but pins only another owner's root is refused, because
// none of its signer chains is anchored in the config's trust anchors.
func TestGenesisNamesItsSigners(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	// The bundle embeds only other's root, so it verifies but is not anchored in f's root.
	c := f.config("wss://connect.hsulab.net/v1/browser")
	c.Genesis = string(f.genesisBundle(t, func(g *policy.MachinePolicy, _ *policy.DeviceLink) {
		g.Signers = []policy.SignerChain{{UserID: testUserID, RootKeyID: policy.KeyIDFor(other.rootPub)}}
	}))
	p, err := c.parse()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyGenesis(p); err == nil {
		t.Fatal("genesis that pins another root accepted")
	}
}

// TestTrustAnchorsAnyOfTheSignerChains accepts a genesis with two signer chains when either one is anchored.
func TestTrustAnchorsAnyOfTheSignerChains(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	c := f.config("wss://connect.hsulab.net/v1/browser")
	c.Genesis = string(f.genesisBundle(t, func(g *policy.MachinePolicy, _ *policy.DeviceLink) {
		g.Signers = append(g.Signers, policy.SignerChain{UserID: otherUserID, RootKeyID: policy.KeyIDFor(other.rootPub)})
	}))
	p, err := c.parse()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyGenesis(p); err != nil {
		t.Fatalf("anchored in one of two chains: %v", err)
	}
}

func TestConfigParseTrustAnchors(t *testing.T) {
	f := newFixture(t)
	good := f.config("wss://connect.hsulab.net/v1/browser")
	for name, mutate := range map[string]func(*Config){
		"not a key ID":   func(c *Config) { c.TrustAnchors = []string{"sha256:AB"} },
		"bare hex":       func(c *Config) { c.TrustAnchors = []string{strings.Repeat("a", 64)} },
		"too many":       func(c *Config) { c.TrustAnchors = slices.Repeat(good.TrustAnchors, MaxTrustAnchors+1) },
		"empty string":   func(c *Config) { c.TrustAnchors = []string{""} },
		"upper-case hex": func(c *Config) { c.TrustAnchors = []string{"sha256:" + strings.Repeat("A", 64)} },
	} {
		t.Run(name, func(t *testing.T) {
			c := good
			mutate(&c)
			if _, err := c.parse(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	c := good
	c.TrustAnchors = slices.Repeat(good.TrustAnchors, MaxTrustAnchors)
	if _, err := c.parse(); err != nil {
		t.Fatalf("%d anchors: %v", MaxTrustAnchors, err)
	}
}

// TestSessionDoesNotDialUnverifiedTarget: with a genesis that does not verify, the session ends with
// target_unverified before it opens the relay (the URL here is closed, so a dial would report network).
func TestSessionDoesNotDialUnverifiedTarget(t *testing.T) {
	f := newFixture(t)
	c := f.config("ws://127.0.0.1:1/v1/browser")
	c.TrustAnchors = []string{policy.KeyIDFor(newFixture(t).rootPub)}
	s, cb := run(t, f, c)
	waitDone(t, s)
	if got := cb.snapshot(); !slices.Equal(got, []string{StateConnecting, "closed:target_unverified"}) {
		t.Fatalf("states %v", got)
	}
}

// tamperPayload returns the envelope with the MACHINE link's label changed: the payload stays a well-formed
// bundle, but the signature no longer covers it.
func tamperPayload(t *testing.T, genesis string) string {
	t.Helper()
	env, err := policy.DecodeEnvelope([]byte(genesis))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `"label":"machine"`, `"label":"machinx"`, 1)
	if changed == string(raw) {
		t.Fatal("no issuedAt to change")
	}
	env.Payload = policy.EncodeBase64URL([]byte(changed))
	out, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// noiseKeyPair returns 32 random bytes, a stand-in for another machine's X25519 Noise public key.
func noiseKeyPair(t *testing.T) ([]byte, error) {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}
