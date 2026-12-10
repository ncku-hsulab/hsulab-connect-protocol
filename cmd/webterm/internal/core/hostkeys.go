package core

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// errHostKey is returned by the host-key callback; the session ends with "host_key".
var errHostKey = errors.New("host key is not pinned for this machine")

// ErrHostKeysUnsupported means the signed document lists host keys, but none of a type this client can
// parse. The session ends with ReasonHostKeysUnsupported.
var ErrHostKeysUnsupported = errors.New("host_keys_unsupported")

// supportedHostKeyAlgorithms are the public key types golang.org/x/crypto/ssh parses (its parsePubKey
// switch, pinned by go.mod). A signed entry of any other type, such as the post-quantum
// ssh-mldsa44-ed25519@openssh.com that macOS 27 sshd adds, cannot be checked here and is skipped. Skipping
// never adds trust: the document is verified before any entry is read. TestSupportedHostKeyAlgorithms keeps
// this list in step with the library.
var supportedHostKeyAlgorithms = map[string]bool{
	ssh.KeyAlgoRSA:        true,
	"ssh-dss":             true, // ssh.InsecureKeyAlgoDSA; spelled out because the constant is deprecated
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
}

// VerifyHostKeys checks the signed hsulab.host-keys/1 document against the machine key, as the hsulab CLI
// does (hsulab-cli sshcmd.VerifyHostKeys): the machine key's ID must be genesisKeyID (the key the owner's
// genesis policy pins), the signature must verify, the document must name machineID and list at least one
// key. It returns the usable keys: entries of a supported type must parse and match their algorithm field
// (otherwise the document is an error), entries of other types are ignored. There is no trust on first use.
func VerifyHostKeys(doc []byte, machineID string, machineKey ed25519.PublicKey, genesisKeyID string) ([]ssh.PublicKey, error) {
	if len(machineKey) != ed25519.PublicKeySize {
		return nil, errors.New("machine_key_unknown")
	}
	if policy.KeyIDFor(machineKey) != genesisKeyID {
		return nil, errors.New("machine_key_mismatch")
	}
	pinned, err := policy.NewEd25519Key(machineKey)
	if err != nil {
		return nil, err
	}
	env, err := policy.DecodeEnvelope(doc)
	if err != nil {
		return nil, fmt.Errorf("host keys: %w", err)
	}
	hk, err := policy.AcceptHostKeys(env, pinned, policy.Verifier{})
	if err != nil {
		return nil, fmt.Errorf("host keys: %w", err)
	}
	if hk.MachineID != machineID {
		return nil, errors.New("host_keys_machine_mismatch")
	}
	if len(hk.HostKeys) == 0 {
		return nil, errors.New("host_keys_empty")
	}
	keys := make([]ssh.PublicKey, 0, len(hk.HostKeys))
	for _, e := range hk.HostKeys {
		if !supportedHostKeyAlgorithms[e.Algorithm] {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("host key %q: %w", e.Algorithm, err)
		}
		if pub.Type() != e.Algorithm {
			return nil, fmt.Errorf("host key algorithm %q does not match its key %q", e.Algorithm, pub.Type())
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, ErrHostKeysUnsupported
	}
	return keys, nil
}

// HostKeyCallback accepts exactly the pinned keys: same algorithm and same key bytes.
func HostKeyCallback(pinned []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		for _, p := range pinned {
			if p.Type() == key.Type() && bytes.Equal(p.Marshal(), key.Marshal()) {
				return nil
			}
		}
		return errHostKey
	}
}

// hostKeyAlgorithms lists the signature algorithms the server may use for the pinned keys, so it presents
// one of them.
func hostKeyAlgorithms(pinned []ssh.PublicKey) []string {
	var algos []string
	seen := map[string]bool{}
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			algos = append(algos, a)
		}
	}
	for _, p := range pinned {
		if p.Type() == ssh.KeyAlgoRSA {
			add(ssh.KeyAlgoRSASHA512)
			add(ssh.KeyAlgoRSASHA256)
			continue
		}
		add(p.Type())
	}
	return algos
}
