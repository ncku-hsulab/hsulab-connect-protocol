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

// TestPasskeyGenesis: the chain's passkey signs the enrollment approval. It verifies with the relying party ID the
// passkey asserted for and is refused with any other.
func TestPasskeyGenesis(t *testing.T) {
	f := newFixture(t)
	pk := newTestPasskey(t)
	c := f.config("wss://connect.hsulab.net/v1/browser")
	c.Genesis = string(f.passkeyGenesisBundle(t, pk, testRPID))

	p, err := c.parse()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyGenesis(p); err != nil {
		t.Fatalf("passkey genesis with its own rpId: %v", err)
	}

	for _, rpID := range []string{"other.example", "portal.example.net", "hsulab.net"} {
		c.RPID = rpID
		p, err := c.parse()
		if err != nil {
			t.Fatalf("rpId %s does not parse: %v", rpID, err)
		}
		if err := verifyGenesis(p); err == nil {
			t.Errorf("rpId %s: passkey genesis accepted", rpID)
		} else {
			t.Log(rpID, err)
		}
	}
}

func memberJWK(public []byte) JWK {
	return JWK{KTY: "OKP", CRV: "Ed25519", X: policy.EncodeBase64URL(public), KID: policy.KeyIDFor(public)}
}

// TestPortalLinkGenesis: Portal added the Passkey that signs the enrollment approval. The bundle verifies only with the
// member key that signed the link.
func TestPortalLinkGenesis(t *testing.T) {
	f := newFixture(t)
	pk := newTestPasskey(t)
	memberPub, memberPriv := edKey(t)
	otherPub, _ := edKey(t)
	c := f.config("wss://connect.hsulab.net/v1/browser")
	c.Genesis = string(f.buildGenesis(t, &pk, memberPriv, testRPID, nil))
	for name, test := range map[string]struct {
		keys []JWK
		code string
	}{
		"its member key":     {[]JWK{memberJWK(otherPub), memberJWK(memberPub)}, ""},
		"no member keys":     {nil, policy.CodeSignerNotInPreviousSet},
		"another member key": {[]JWK{memberJWK(otherPub)}, policy.CodeSignerNotInPreviousSet},
	} {
		t.Run(name, func(t *testing.T) {
			c := c
			c.MemberKeys = test.keys
			p, err := c.parse()
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyGenesis(p); policy.CodeOf(err) != test.code || (test.code == "") != (err == nil) {
				t.Fatalf("got %v, want code %q", err, test.code)
			}
		})
	}
}

func TestConfigParseMemberKeys(t *testing.T) {
	f := newFixture(t)
	public, _ := edKey(t)
	for name, mutate := range map[string]func(*JWK){
		"kid of another key": func(k *JWK) { k.KID = policy.KeyIDFor(f.rootPub) },
		"another curve":      func(k *JWK) { k.CRV = "X25519" },
		"another key type":   func(k *JWK) { k.KTY = "EC" },
		"short key":          func(k *JWK) { k.X = "AA" },
	} {
		t.Run(name, func(t *testing.T) {
			key := memberJWK(public)
			mutate(&key)
			c := f.config("wss://connect.hsulab.net/v1/browser")
			c.MemberKeys = []JWK{key}
			if _, err := c.parse(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	c := f.config("wss://connect.hsulab.net/v1/browser")
	c.MemberKeys = slices.Repeat([]JWK{memberJWK(public)}, MaxMemberKeys+1)
	if _, err := c.parse(); err == nil {
		t.Fatal("too many keys accepted")
	}
}

func TestCheckRPID(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." +
		strings.Repeat("d", 61)
	for _, ok := range []string{"portal.hsulab.net", "localhost", "a-b.c1.example", long[:253]} {
		if err := CheckRPID(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "Portal.hsulab.net", "portal.hsulab.net.", ".hsulab.net", "a..b", "-a.b", "a-.b",
		"[::1]", "a b", "https://portal.hsulab.net", "portal.hsulab.net:443", "a_b.example",
		strings.Repeat("a", 64) + ".net", long + "e",
	} {
		if err := CheckRPID(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestCheckTrustAnchors(t *testing.T) {
	id := "sha256:" + strings.Repeat("0", 64)
	if err := CheckTrustAnchors(nil); err != nil {
		t.Fatal(err)
	}
	if err := CheckTrustAnchors(slices.Repeat([]string{id}, MaxTrustAnchors)); err != nil {
		t.Fatal(err)
	}
	for name, anchors := range map[string][]string{
		"too many":   slices.Repeat([]string{id}, MaxTrustAnchors+1),
		"bare hex":   {strings.Repeat("0", 64)},
		"short":      {"sha256:00"},
		"one of two": {id, "sha256:XYZ"},
	} {
		if err := CheckTrustAnchors(anchors); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestConfigParseRPID: rpId is required and must be a hostname; anything else is invalid_config.
func TestConfigParseRPID(t *testing.T) {
	f := newFixture(t)
	good := f.config("wss://connect.hsulab.net/v1/browser")
	for _, bad := range []string{"", "https://portal.hsulab.net", "Portal.hsulab.net"} {
		c := good
		c.RPID = bad
		if _, err := c.parse(); err == nil {
			t.Errorf("rpId %q: accepted", bad)
		}
	}
}
