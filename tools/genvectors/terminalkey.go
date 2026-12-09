package main

import (
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ---- web terminal keys (PROTOCOL.md 12.8) ----

type terminalExpect struct {
	Accept bool   `json:"accept,omitempty"`
	Reject string `json:"reject,omitempty"`
	// On accept: the terminal key, its signer, the Passkey behind a session-key signer, and CanOpen at now
	// ("" when a new stream may open, else its code).
	KeyID           string `json:"keyId,omitempty"`
	SignerKeyID     string `json:"signerKeyId,omitempty"`
	DelegationKeyID string `json:"delegationKeyId,omitempty"`
	Open            string `json:"open,omitempty"`
}

type terminalCase struct {
	Name       string            `json:"name"`
	Now        string            `json:"now"`
	Verifier   verifierJSON      `json:"verifier"`
	UserID     string            `json:"userId"`
	Links      []policy.Envelope `json:"links"`
	Envelope   policy.Envelope   `json:"envelope"`
	Delegation *policy.Envelope  `json:"delegation,omitempty"`
	Expect     terminalExpect    `json:"expect"`
}

type terminalFile struct {
	Format string         `json:"format"`
	Suite  string         `json:"suite"`
	Cases  []terminalCase `json:"cases"`
}

// terminalDoc returns the payload of a terminal-key/1 document for user on the vector machine, issued at at for lifetime.
func terminalDoc(user string, at time.Time, lifetime time.Duration) []byte {
	key := ed25519Key("terminal key")
	noise := label("noise: terminal key")
	doc := policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: user, MachineID: machineID,
		PublicKey: policy.EncodeBase64URL(key.pin.Public), KeyID: key.pin.ID,
		NoiseKey: policy.EncodeBase64URL(noise), NoiseKeyID: policy.KeyIDFor(noise),
		Label: "終端機 · Safari", Nonce: policy.EncodeBase64URL(label("terminal nonce")[:16]),
		IssuedAt: policy.NewTimestamp(at), ExpiresAt: policy.NewTimestamp(at.Add(lifetime)),
	}
	payload, err := jcs.Marshal(doc)
	must(err)
	return payload
}

func terminalKeyVectors() terminalFile {
	// User A: CLI root, then Passkey P added by the root. The browser's session key S is delegated by P.
	chainA := newUserChain(userA, ed25519Key("terminal A root"), "A root")
	passkey := es256Passkey("terminal passkey A")
	chainA.add(chainA.root, passkey, "iCloud 鑰匙圈")
	browser := newSessionKey("terminal browser A")
	terminalID := ed25519Key("terminal key").pin.ID

	base := func(name string, env policy.Envelope, delegation *policy.Envelope, expect terminalExpect) terminalCase {
		return terminalCase{
			Name: name, Now: nowString(), Verifier: verifier(), UserID: userA, Links: chainA.links,
			Envelope: env, Delegation: delegation, Expect: expect,
		}
	}
	byPasskey := func(user string, at time.Time, lifetime time.Duration) policy.Envelope {
		payload := terminalDoc(user, at, lifetime)
		return policy.NewEnvelope(payload, passkey.sign(payload))
	}
	bySession := func(at time.Time) policy.Envelope {
		payload := terminalDoc(userA, at, 8*time.Hour)
		return policy.NewEnvelope(payload, browser.sign(payload))
	}
	day := 24 * time.Hour
	recent := browser.delegation(passkey, now.Add(-5*time.Minute), 30*day)
	// Signed 20 minutes ago: the terminal key issued 18 minutes ago is inside the window of that sign-in, but the window
	// closed at 15 minutes before now, so the document is too old to accept (CheckHighRisk's lower bound).
	signIn20 := browser.delegation(passkey, now.Add(-20*time.Minute), 30*day)
	old := browser.delegation(passkey, now.Add(-3*time.Hour), 30*day)
	cliPayload := terminalDoc(userA, now, 8*time.Hour)
	accepted := func(signer, delegator, open string) terminalExpect {
		return terminalExpect{Accept: true, KeyID: terminalID, SignerKeyID: signer, DelegationKeyID: delegator, Open: open}
	}

	// User A' with only an implicit Passkey root (a web-only account, 12.3.4): the first signature doubles as
	// the root, through the terminal key itself or its delegation. Another Passkey trusts nothing.
	rootOnly, err := policy.PasskeyRootDescriptor(userA, label("terminal passkey A credential"), passkey.pin.Public)
	must(err)
	stranger := es256Passkey("terminal passkey stranger")
	strangerPayload := terminalDoc(userA, now, 8*time.Hour)
	onRoot := func(c terminalCase) terminalCase {
		c.Links = []policy.Envelope{rootOnly}
		return c
	}

	return terminalFile{Format: formatName, Suite: "terminal-key", Cases: []terminalCase{
		base("accepted: signed by a Passkey of the chain", byPasskey(userA, now, 8*time.Hour), nil,
			accepted(passkey.pin.ID, "", "")),
		base("accepted: signed by a session key within 10 minutes of its sign-in", bySession(now), &recent,
			accepted(browser.pin.ID, passkey.pin.ID, "")),
		base("accepted, but no new stream: issued more than 10 minutes ago", byPasskey(userA, now.Add(-20*time.Minute), 8*time.Hour), nil,
			accepted(passkey.pin.ID, "", policy.CodeTerminalKeyClosed)),
		base("rejected: signed by a session key after its high-risk window has closed", bySession(now.Add(-18*time.Minute)), &signIn20,
			terminalExpect{Reject: policy.CodeSessionKeyStale}),
		base("rejected: signed by a session key hours after its sign-in", bySession(now), &old,
			terminalExpect{Reject: policy.CodeSessionKeyStale}),
		base("rejected: a session-key signature without its delegation", bySession(now), nil,
			terminalExpect{Reject: policy.CodeTerminalKeyInvalid}),
		base("rejected: a Passkey signature that carries a delegation", byPasskey(userA, now, 8*time.Hour), &recent,
			terminalExpect{Reject: policy.CodeTerminalKeyInvalid}),
		base("rejected: signed by a CLI key of the chain", policy.NewEnvelope(cliPayload, chainA.root.sign(cliPayload)), nil,
			terminalExpect{Reject: policy.CodeTerminalKeyInvalid}),
		base("rejected: userId of another user", byPasskey(userB, now, 8*time.Hour), nil,
			terminalExpect{Reject: policy.CodeTerminalKeyInvalid}),
		base("rejected: expired", byPasskey(userA, now.Add(-9*time.Hour), 8*time.Hour), nil,
			terminalExpect{Reject: policy.CodeTerminalKeyExpired}),
		base("rejected: issued in the future", byPasskey(userA, now.Add(10*time.Minute), 8*time.Hour), nil,
			terminalExpect{Reject: policy.CodeIssuedInFuture}),
		base("rejected: a lifetime over 8 hours", byPasskey(userA, now, 8*time.Hour+time.Second), nil,
			terminalExpect{Reject: policy.CodeTerminalKeyInvalid}),
		onRoot(base("accepted: implicit Passkey root signs the terminal key itself", byPasskey(userA, now, 8*time.Hour), nil,
			accepted(passkey.pin.ID, "", ""))),
		onRoot(base("accepted: implicit Passkey root signs the session key's delegation", bySession(now), &recent,
			accepted(browser.pin.ID, passkey.pin.ID, ""))),
		onRoot(base("rejected: implicit Passkey root, signed by another Passkey",
			policy.NewEnvelope(strangerPayload, stranger.sign(strangerPayload)), nil,
			terminalExpect{Reject: policy.CodeSignerNotInPreviousSet})),
	}}
}
