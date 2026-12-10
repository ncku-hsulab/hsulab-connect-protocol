package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// mldsa44Line is an ssh-mldsa44-ed25519@openssh.com public key line as macOS 27 sshd writes it. The bytes
// are fabricated (x/crypto cannot parse the type, so the client never reads them); only the shape matters.
func mldsa44Line(t *testing.T) (algorithm, line string) {
	t.Helper()
	algorithm = "ssh-mldsa44-ed25519@openssh.com"
	blob := ssh.Marshal(struct {
		Name string
		Key  []byte
	}{algorithm, make([]byte, 1312+32)})
	if _, err := rand.Read(blob[len(blob)-64:]); err != nil {
		t.Fatal(err)
	}
	return algorithm, algorithm + " " + base64.StdEncoding.EncodeToString(blob)
}

// signedHostKeyEntries signs a host-keys document with exactly these entries, as hsulabd does, but without
// requiring each entry to be a parsed ssh.PublicKey (the document is signed whatever the entries say).
func signedHostKeyEntries(t *testing.T, f *fixture, entries ...policy.HostKeyEntry) []byte {
	t.Helper()
	doc := policy.HostKeys{Type: policy.TypeHostKeys, MachineID: testMachineID, IssuedAt: policy.NewTimestamp(time.Now())}
	doc.HostKeys = append([]policy.HostKeyEntry{}, entries...)
	env, err := signEnvelope(t, doc, f.machinePub, f.machinePriv).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func authorizedLine(t *testing.T, k ssh.PublicKey) string {
	t.Helper()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestVerifyHostKeysSkipsUnsupportedTypes(t *testing.T) {
	f := newFixture(t)
	genesis := policy.KeyIDFor(f.machinePub)
	mldsaAlg, mldsaLine := mldsa44Line(t)
	ed := policy.HostKeyEntry{Algorithm: ssh.KeyAlgoED25519, PublicKey: authorizedLine(t, f.hostSigner.PublicKey())}
	mldsa := policy.HostKeyEntry{Algorithm: mldsaAlg, PublicKey: mldsaLine}
	otherEd := policy.HostKeyEntry{Algorithm: ssh.KeyAlgoED25519, PublicKey: authorizedLine(t, sshSigner(t).PublicKey())}

	tests := []struct {
		name    string
		entries []policy.HostKeyEntry
		want    []string // algorithms of the usable keys, in document order
		wantErr error    // sentinel, checked with errors.Is
		wantAny bool     // any other error
	}{
		{
			name:    "ed25519 and an unsupported post-quantum key",
			entries: []policy.HostKeyEntry{ed, mldsa},
			want:    []string{ssh.KeyAlgoED25519},
		},
		{
			name:    "unsupported key first",
			entries: []policy.HostKeyEntry{mldsa, otherEd},
			want:    []string{ssh.KeyAlgoED25519},
		},
		{
			name:    "only unsupported types",
			entries: []policy.HostKeyEntry{mldsa},
			wantErr: ErrHostKeysUnsupported,
		},
		{
			name:    "malformed supported key is still an error",
			entries: []policy.HostKeyEntry{{Algorithm: ssh.KeyAlgoED25519, PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA-truncated"}, mldsa},
			wantAny: true,
		},
		{
			name:    "supported algorithm field does not match its key",
			entries: []policy.HostKeyEntry{{Algorithm: ssh.KeyAlgoECDSA256, PublicKey: ed.PublicKey}},
			wantAny: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := signedHostKeyEntries(t, f, tc.entries...)
			keys, err := VerifyHostKeys(doc, testMachineID, f.machinePub, genesis)
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			case tc.wantAny:
				if err == nil {
					t.Fatalf("accepted %d keys, want an error", len(keys))
				}
				return
			case err != nil:
				t.Fatalf("verify: %v", err)
			}
			var got []string
			for _, k := range keys {
				got = append(got, k.Type())
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("usable algorithms %v, want %v", got, tc.want)
			}
			// Only usable keys reach the handshake: the server may present only these.
			if algos := hostKeyAlgorithms(keys); len(algos) != len(tc.want) || algos[0] != tc.want[0] {
				t.Fatalf("hostKeyAlgorithms %v, want %v", algos, tc.want)
			}
		})
	}
}

// A signature over a document with unsupported entries still has to verify: ignoring an entry is not a way
// around the signature check.
func TestVerifyHostKeysStillChecksSignatureWithUnsupportedEntries(t *testing.T) {
	f := newFixture(t)
	mldsaAlg, mldsaLine := mldsa44Line(t)
	doc := signedHostKeyEntries(t, f, policy.HostKeyEntry{Algorithm: mldsaAlg, PublicKey: mldsaLine})
	doc = []byte(strings.Replace(string(doc), `"signature":"`, `"signature":"AAAA`, 1))
	_, err := VerifyHostKeys(doc, testMachineID, f.machinePub, policy.KeyIDFor(f.machinePub))
	if err == nil || errors.Is(err, ErrHostKeysUnsupported) {
		t.Fatalf("tampered document: err = %v, want a signature error", err)
	}
}

// TestSupportedHostKeyAlgorithms keeps the allowlist in step with x/crypto: every key type the test can
// generate must be listed and must parse, and the post-quantum type must not be listed.
func TestSupportedHostKeyAlgorithms(t *testing.T) {
	ecdsaKey := func(c elliptic.Curve) ssh.PublicKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _ := edKey(t)
	edSSH, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []ssh.PublicKey{edSSH, rsaPub, ecdsaKey(elliptic.P256()), ecdsaKey(elliptic.P384()), ecdsaKey(elliptic.P521())} {
		if !supportedHostKeyAlgorithms[k.Type()] {
			t.Errorf("%s is parsed by x/crypto but not listed as supported", k.Type())
		}
		if _, _, _, _, err := ssh.ParseAuthorizedKey(ssh.MarshalAuthorizedKey(k)); err != nil {
			t.Errorf("%s: %v", k.Type(), err)
		}
	}
	if _, listed := supportedHostKeyAlgorithms["ssh-mldsa44-ed25519@openssh.com"]; listed {
		t.Error("the post-quantum type is listed as supported")
	}
}
