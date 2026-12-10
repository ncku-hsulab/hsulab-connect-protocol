package core

import (
	"regexp"
)

// States passed to Callbacks.OnState, in order: StateConnecting, StateConnected (when SSH is up), then
// exactly one StateClosed with a reason.
const (
	StateConnecting = "connecting"
	StateConnected  = "connected"
	StateClosed     = "closed"
)

// End reasons, the detail of StateClosed. A relay refusal (close code 4403) passes its own code through,
// for example "browser_key_closed" or "target_offline".
const (
	// ReasonClosed is a normal end: the remote shell exited, the relay closed with 1000, or Close was called.
	ReasonClosed = "closed"
	// ReasonNetwork is a dropped or abnormally closed socket, or a dead connection.
	ReasonNetwork = "network"
	// ReasonHostKey is a host key that the signed host-keys document does not pin, or a document that does
	// not verify.
	ReasonHostKey = "host_key"
	// ReasonHostKeysUnsupported is a signed host-keys document whose keys are all of a type this client
	// cannot parse (for example a post-quantum type). Nothing is pinned, so nothing is connected.
	ReasonHostKeysUnsupported = "host_keys_unsupported"
	// ReasonHandshake is a failed Noise handshake or SSH authentication, or a signing callback that failed.
	ReasonHandshake = "handshake"
	// ReasonInvalidConfig is a config that does not parse.
	ReasonInvalidConfig = "invalid_config"
	// ReasonTargetUnverified is a machine whose genesis does not verify, or does not pin this machine and an
	// anchored owner. Nothing is connected.
	ReasonTargetUnverified = "target_unverified"
	// ReasonRefused stands for a 4403 refusal whose reason is not a well-formed code.
	ReasonRefused = "refused"
)

// WebSocket close codes the relay uses (PROTOCOL.md 12.8, "Refusals").
const (
	CloseNormal    = 1000
	CloseGoingAway = 1001
	CloseRefused   = 4403
)

// CloseStatus is how the WebSocket ended. Known is false while it is open (or when it ended without a
// close event, which the transports report as 1006).
type CloseStatus struct {
	Known  bool
	Code   int
	Reason string
}

var refusalCodeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,122}$`)

// RefusalCode returns the reason code of a relay refusal (close 4403). A malformed reason, which the page
// could not word, becomes ReasonRefused. ok is false for any other close.
func RefusalCode(s CloseStatus) (code string, ok bool) {
	if !s.Known || s.Code != CloseRefused {
		return "", false
	}
	if !refusalCodeRE.MatchString(s.Reason) {
		return ReasonRefused, true
	}
	return s.Reason, true
}

// stage is how far a session got before it ended.
type stage int

const (
	stageSetup     stage = iota // config, host keys, dial
	stageHandshake              // relay hello, proof, Noise, SSH auth, pty and shell
	stageConnected              // shell running
)

// outcome is everything reasonFor needs to name why a session ended.
type outcome struct {
	stage      stage
	userClosed bool // Close was called
	hostKey    bool // the host-key callback refused
	dead       bool // a keepalive went unanswered
	socket     CloseStatus
	// failed is set when the step at stage returned an error (not a normal remote exit).
	failed bool
}

// reasonFor names the end of a session. In order: Close was called; the host key was refused; a keepalive
// went unanswered; the remote shell exited; the relay refused (4403); the socket dropped or closed
// abnormally; then by stage.
func reasonFor(o outcome) string {
	switch {
	case o.userClosed:
		return ReasonClosed
	case o.hostKey:
		return ReasonHostKey
	case o.dead:
		return ReasonNetwork
	case o.stage == stageConnected && !o.failed:
		// An exit status (or signal) arrived: the shell ended, whatever the socket does afterwards.
		return ReasonClosed
	}
	if code, ok := RefusalCode(o.socket); ok {
		return code
	}
	normal := o.socket.Code == CloseNormal || o.socket.Code == CloseGoingAway
	if o.socket.Known && !normal {
		return ReasonNetwork
	}
	switch o.stage {
	case stageSetup:
		return ReasonNetwork
	case stageHandshake:
		return ReasonHandshake
	default:
		// The stream ended without an exit status: a normal close (1000) is a normal end.
		if o.socket.Known {
			return ReasonClosed
		}
		return ReasonNetwork
	}
}
