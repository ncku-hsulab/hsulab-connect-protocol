package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- login-bound browser signing (PROTOCOL.md 12.3) ----

type sessionCase struct {
	Name     string       `json:"name"`
	Now      string       `json:"now"`
	Verifier verifierJSON `json:"verifier"`
	Initial  stateJSON    `json:"initial"`
	// Previous is the accepted version 1 (base64url payload), the state's Previous.
	Previous string          `json:"previous"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   expectJSON      `json:"expect"`
}

type sessionFile struct {
	Format string        `json:"format"`
	Suite  string        `json:"suite"`
	Cases  []sessionCase `json:"cases"`
}

// sessionKey is a browser session key (P-256) derived from a fixed label. Test-only.
type sessionKey struct {
	priv  *ecdsa.PrivateKey
	point []byte
	pin   policy.PinnedKey
}

func newSessionKey(name string) sessionKey {
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), label("session: "+name))
	must(err)
	point, err := priv.PublicKey.Bytes()
	must(err)
	pin, err := policy.NewP256Key(point)
	must(err)
	return sessionKey{priv: priv, point: point, pin: pin}
}

// signP256 is a WebCrypto-style ECDSA signature: SHA-256, r‖s in 64 bytes.
func (k sessionKey) sign(payload []byte) policy.Signature {
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	must(err)
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return policy.Signature{Type: policy.KeyTypeP256, KeyID: k.pin.ID, Signature: policy.EncodeBase64URL(raw)}
}

// delegation is a session-key/1 document for k issued at at, signed by signer (a Passkey, or a CLI key for a
// negative case).
func (k sessionKey) delegation(signer keyPair, at time.Time, lifetime time.Duration) policy.Envelope {
	doc := policy.SessionKeyDoc{
		Type: policy.TypeSessionKey, PublicKey: policy.EncodeBase64URL(k.point), KeyID: k.pin.ID,
		Label: "Safari · MacBook", Nonce: policy.EncodeBase64URL(label("nonce")[:16]),
		IssuedAt: policy.NewTimestamp(at), ExpiresAt: policy.NewTimestamp(at.Add(lifetime)),
	}
	payload, err := jcs.Marshal(doc)
	must(err)
	return policy.NewEnvelope(payload, signer.sign(payload))
}

// sessionPolicy is version 2 of the vector machine, after prev, with grants and issuedAt.
func sessionPolicy(prevHash string, signers []policy.SignerChain, grants []policy.Grant, at time.Time) []byte {
	var doc policy.MachinePolicy
	must(json.Unmarshal(policyPayload(2, prevHash, signers, grants), &doc))
	doc.IssuedAt = policy.NewTimestamp(at)
	out, err := jcs.Marshal(doc)
	must(err)
	return out
}

// sessionGenesis is version 1 of the vector machine.
func sessionGenesis(signers []policy.SignerChain, grants []policy.Grant, at time.Time) []byte {
	var doc policy.MachinePolicy
	must(json.Unmarshal(policyPayload(1, "", signers, grants), &doc))
	doc.IssuedAt = policy.NewTimestamp(at)
	out, err := jcs.Marshal(doc)
	must(err)
	return out
}

func sessionKeyVectors() sessionFile {
	// User A: CLI root, then passkey P added by the root. The browser's session key S is delegated by P.
	chainA := newUserChain(userA, ed25519Key("session A root"), "A root")
	passkey := es256Passkey("session passkey A")
	chainA.add(chainA.root, passkey, "iCloud 鑰匙圈")
	browser := newSessionKey("browser A")
	other := newSessionKey("browser B")
	pinA := chainA.pin()

	v1Grants := []policy.Grant{grant(grantOne, userA, chainA.root.pin.ID)}
	p1 := sessionGenesis([]policy.SignerChain{pinA}, v1Grants, issuedAt)
	h1 := policy.HashBase64URL(p1)
	state := stateJSON{
		Kind: "LAB", MachineID: machineID, MachineKeyID: machineKey().pin.ID, OwnerUserID: ownerUser, Version: 1, HeadHash: h1,
		Signers: []policy.SignerChain{pinA}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{},
	}

	share := grant(grantTwo, userB, ed25519Key("device B root").pin.ID)
	ssh := share
	ssh.Permissions = []string{"VIEW", "FORWARD", "SSH"}
	ssh.SSHAccounts = []string{"lin"}

	signedAt := now // the documents are signed at the verifier's clock
	withDelegation := func(d policy.Envelope) []policy.ChainProof {
		return []policy.ChainProof{{Links: chainA.links, Delegation: &d}}
	}
	sessionEnvelope := func(grants []policy.Grant, at time.Time, key sessionKey, d policy.Envelope) policy.Envelope {
		payload := sessionPolicy(h1, []policy.SignerChain{pinA}, grants, at)
		return policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{key.sign(payload)}, Chains: withDelegation(d)}
	}
	accept := func(env policy.Envelope) expectJSON {
		raw, err := policy.DecodeBase64URL(env.Payload)
		must(err)
		return expectJSON{Accept: true, Version: 2, HeadHash: policy.HashBase64URL(raw)}
	}
	day := 24 * time.Hour
	signedInHoursAgo := browser.delegation(passkey, now.Add(-3*time.Hour), 30*day)
	signedInJustNow := browser.delegation(passkey, now.Add(-5*time.Minute), 30*day)
	base := func(name string, env policy.Envelope, expect expectJSON) sessionCase {
		return sessionCase{Name: name, Now: nowString(), Verifier: verifier(), Initial: state, Previous: policy.EncodeBase64URL(p1), Envelope: env, Expect: expect}
	}

	lowRisk := sessionEnvelope(append(v1Grants, share), signedAt, browser, signedInHoursAgo)
	highRiskLate := sessionEnvelope(append(v1Grants, ssh), signedAt, browser, signedInHoursAgo)
	highRiskSoon := sessionEnvelope(append(v1Grants, ssh), signedAt, browser, signedInJustNow)
	expired := sessionEnvelope(append(v1Grants, share), signedAt, browser, browser.delegation(passkey, now.Add(-31*day), 30*day))
	byCLI := sessionEnvelope(append(v1Grants, share), signedAt, browser, browser.delegation(chainA.root, now.Add(-time.Hour), 30*day))
	wrongKey := sessionEnvelope(append(v1Grants, share), signedAt, other, signedInHoursAgo)

	// User B's chain is not pinned: its Passkey's delegation lends nothing.
	chainB := newUserChain(userB, ed25519Key("session B root"), "B root")
	passkeyB := es256Passkey("session passkey B")
	chainB.add(chainB.root, passkeyB, "B passkey")
	foreignDelegation := browser.delegation(passkeyB, now.Add(-time.Hour), 30*day)
	foreignPayload := sessionPolicy(h1, []policy.SignerChain{pinA}, append(v1Grants, share), signedAt)
	foreign := policy.Envelope{
		Payload: policy.EncodeBase64URL(foreignPayload), Signatures: []policy.Signature{browser.sign(foreignPayload)},
		Chains: []policy.ChainProof{{Links: chainB.links, Delegation: &foreignDelegation}},
	}

	revoked := base("rejected: a revoked session key", lowRisk, expectJSON{Reject: policy.CodeSignerRevoked})
	revoked.Initial.RevokedDeviceKeys = []revokedKeyJSON{revokedAtLen(chainA.userID, browser.pin.ID, chainA.links, len(chainA.links))}

	// Backdated: version 1 was issued at 12:00; a high-risk version dated 11:59 inside its sign-in's window.
	backdated := base("rejected: a session-signed high-risk version dated before the previous version",
		sessionEnvelope(append(v1Grants, ssh), now.Add(-time.Minute), browser, browser.delegation(passkey, now.Add(-4*time.Minute), 30*day)),
		expectJSON{Reject: policy.CodeIssuedBeforePrevious})
	p1Later := sessionGenesis([]policy.SignerChain{pinA}, v1Grants, now)
	backdated.Previous = policy.EncodeBase64URL(p1Later)
	backdated.Initial.HeadHash = policy.HashBase64URL(p1Later)
	backdatedPayload := sessionPolicy(policy.HashBase64URL(p1Later), []policy.SignerChain{pinA}, append(v1Grants, ssh), now.Add(-time.Minute))
	backdatedDelegation := browser.delegation(passkey, now.Add(-4*time.Minute), 30*day)
	backdated.Envelope = policy.Envelope{
		Payload: policy.EncodeBase64URL(backdatedPayload), Signatures: []policy.Signature{browser.sign(backdatedPayload)},
		Chains: withDelegation(backdatedDelegation),
	}

	// User C's chain is only an implicit passkey root (the first sign-in rooted it). The same Passkey's
	// delegation completes it, and the session key signs.
	passkeyC := es256Passkey("session passkey C")
	rootDoc := policy.ChainRootDoc{Type: policy.TypeChainRoot, UserID: userA, CredentialID: policy.EncodeBase64URL(label("credential C")), PublicKey: policy.EncodeBase64URL(passkeyC.pin.Public)}
	rootRaw, err := jcs.Marshal(rootDoc)
	must(err)
	implicit := policy.Envelope{Payload: policy.EncodeBase64URL(rootRaw), Signatures: []policy.Signature{}}
	pinC := policy.SignerChain{UserID: userA, RootKeyID: passkeyC.pin.ID}
	p1C := sessionGenesis([]policy.SignerChain{pinC}, v1Grants, issuedAt)
	rootedState := state
	rootedState.Signers = []policy.SignerChain{pinC}
	rootedState.HeadHash = policy.HashBase64URL(p1C)
	rootedDelegation := browser.delegation(passkeyC, now.Add(-time.Hour), 30*day)
	rootedPayload := sessionPolicy(rootedState.HeadHash, []policy.SignerChain{pinC}, append(v1Grants, share), signedAt)
	rooted := sessionCase{
		Name: "accepted: an implicit passkey root completed by its own delegation", Now: nowString(), Verifier: verifier(),
		Initial: rootedState, Previous: policy.EncodeBase64URL(p1C),
		Envelope: policy.Envelope{
			Payload: policy.EncodeBase64URL(rootedPayload), Signatures: []policy.Signature{browser.sign(rootedPayload)},
			Chains: []policy.ChainProof{{Links: []policy.Envelope{implicit}, Delegation: &rootedDelegation}},
		},
	}
	rooted.Expect = accept(rooted.Envelope)
	// The same implicit root, with no delegation and a signature by another key: it trusts nothing.
	unrooted := rooted
	unrooted.Name = "rejected: an implicit passkey root that signs nothing in the envelope"
	unrooted.Envelope = policy.Envelope{
		Payload: policy.EncodeBase64URL(rootedPayload), Signatures: []policy.Signature{chainA.root.sign(rootedPayload)},
		Chains: []policy.ChainProof{{Links: []policy.Envelope{implicit}}},
	}
	unrooted.Expect = expectJSON{Reject: policy.CodeSignerNotInPreviousSet}
	// The first signature doubles as the root: the implicit root's Passkey signs the policy itself.
	direct := rooted
	direct.Name = "accepted: an implicit passkey root that signs the envelope itself"
	direct.Envelope = policy.Envelope{
		Payload: policy.EncodeBase64URL(rootedPayload), Signatures: []policy.Signature{passkeyC.sign(rootedPayload)},
		Chains: []policy.ChainProof{{Links: []policy.Envelope{implicit}}},
	}
	direct.Expect = accept(direct.Envelope)

	return sessionFile{Format: formatName, Suite: "session-key", Cases: []sessionCase{
		base("accepted: a lower-risk version signed by a session key hours after its sign-in", lowRisk, accept(lowRisk)),
		base("accepted: a high-risk version signed within 10 minutes of the sign-in", highRiskSoon, accept(highRiskSoon)),
		base("rejected: a high-risk version signed hours after the sign-in", highRiskLate, expectJSON{Reject: policy.CodeSessionKeyStale}),
		base("rejected: an expired delegation", expired, expectJSON{Reject: policy.CodeSessionKeyExpired}),
		base("rejected: a delegation signed by a CLI key", byCLI, expectJSON{Reject: policy.CodeSessionKeyInvalid}),
		base("rejected: a signature by a session key the delegation does not name", wrongKey, expectJSON{Reject: policy.CodeSignerNotInPreviousSet}),
		base("rejected: a delegation by a Passkey of a chain that is not pinned", foreign, expectJSON{Reject: policy.CodeSignerNotInPreviousSet}),
		revoked,
		backdated,
		rooted,
		unrooted,
		direct,
	}}
}
