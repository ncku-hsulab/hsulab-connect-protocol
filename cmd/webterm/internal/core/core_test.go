package core

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestVerifyHostKeys(t *testing.T) {
	f := newFixture(t)
	genesis := policy.KeyIDFor(f.machinePub)

	keys, err := VerifyHostKeys(f.hostKeys, testMachineID, f.machinePub, genesis)
	if err != nil || len(keys) != 1 {
		t.Fatalf("verify: %v, %v", keys, err)
	}

	otherPub, otherPriv := edKey(t)
	for name, check := range map[string]func() error{
		"tampered signature": func() error {
			doc := strings.Replace(string(f.hostKeys), `"signature":"`, `"signature":"AAAA`, 1)
			_, err := VerifyHostKeys([]byte(doc), testMachineID, f.machinePub, genesis)
			return err
		},
		"another machine's document": func() error {
			doc := signedHostKeys(t, "99999999-2222-4333-8444-555555555555", f.machinePub, f.machinePriv, f.hostSigner.PublicKey())
			_, err := VerifyHostKeys(doc, testMachineID, f.machinePub, genesis)
			return err
		},
		"signed by another key": func() error {
			doc := signedHostKeys(t, testMachineID, otherPub, otherPriv, f.hostSigner.PublicKey())
			_, err := VerifyHostKeys(doc, testMachineID, f.machinePub, genesis)
			return err
		},
		"machine key is not the genesis key": func() error {
			_, err := VerifyHostKeys(f.hostKeys, testMachineID, f.machinePub, policy.KeyIDFor(otherPub))
			return err
		},
		"no host keys": func() error {
			doc := signedHostKeys(t, testMachineID, f.machinePub, f.machinePriv)
			_, err := VerifyHostKeys(doc, testMachineID, f.machinePub, genesis)
			return err
		},
		"not an envelope": func() error {
			_, err := VerifyHostKeys([]byte(`{"hostKeys":[]}`), testMachineID, f.machinePub, genesis)
			return err
		},
	} {
		if check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostKeyCallbackAcceptsOnlyPinnedKeys(t *testing.T) {
	f := newFixture(t)
	pinned := []ssh.PublicKey{f.hostSigner.PublicKey()}
	cb := HostKeyCallback(pinned)
	if err := cb("m:22", streamAddr{}, f.hostSigner.PublicKey()); err != nil {
		t.Fatalf("pinned key refused: %v", err)
	}
	if err := cb("m:22", streamAddr{}, sshSigner(t).PublicKey()); err == nil {
		t.Fatal("other key accepted")
	}
	if got := hostKeyAlgorithms(pinned); len(got) != 1 || got[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithms %v", got)
	}
}

func TestRefusalCode(t *testing.T) {
	for _, tc := range []struct {
		status CloseStatus
		code   string
		ok     bool
	}{
		{CloseStatus{Known: true, Code: 4403, Reason: "browser_key_closed"}, "browser_key_closed", true},
		{CloseStatus{Known: true, Code: 4403, Reason: "target_offline"}, "target_offline", true},
		{CloseStatus{Known: true, Code: 4403, Reason: ""}, ReasonRefused, true},
		{CloseStatus{Known: true, Code: 4403, Reason: "<script>"}, ReasonRefused, true},
		{CloseStatus{Known: true, Code: 4403, Reason: strings.Repeat("a", 124)}, ReasonRefused, true},
		{CloseStatus{Known: true, Code: 1000, Reason: "browser_key_closed"}, "", false},
		{CloseStatus{Code: 4403, Reason: "browser_key_closed"}, "", false},
	} {
		code, ok := RefusalCode(tc.status)
		if code != tc.code || ok != tc.ok {
			t.Errorf("%+v: %q %v, want %q %v", tc.status, code, ok, tc.code, tc.ok)
		}
	}
}

func TestReasonFor(t *testing.T) {
	normal := CloseStatus{Known: true, Code: CloseNormal}
	abnormal := CloseStatus{Known: true, Code: 1006}
	refused := CloseStatus{Known: true, Code: CloseRefused, Reason: "browser_limit"}
	for _, tc := range []struct {
		name string
		o    outcome
		want string
	}{
		{"page closed while connecting", outcome{stage: stageHandshake, userClosed: true, failed: true, socket: abnormal}, ReasonClosed},
		{"page closed while connected", outcome{stage: stageConnected, userClosed: true, failed: true}, ReasonClosed},
		{"host key", outcome{stage: stageHandshake, hostKey: true, failed: true, socket: normal}, ReasonHostKey},
		{"dial failed", outcome{stage: stageSetup}, ReasonNetwork},
		{"refused before the handshake", outcome{stage: stageHandshake, failed: true, socket: refused}, "browser_limit"},
		{"refused after the shell started", outcome{stage: stageConnected, failed: true, socket: refused}, "browser_limit"},
		{"dropped during the handshake", outcome{stage: stageHandshake, failed: true, socket: abnormal}, ReasonNetwork},
		{"handshake failed", outcome{stage: stageHandshake, failed: true, socket: normal}, ReasonHandshake},
		{"handshake failed, socket open", outcome{stage: stageHandshake, failed: true}, ReasonHandshake},
		{"shell exited", outcome{stage: stageConnected}, ReasonClosed},
		{"shell exited, socket then dropped", outcome{stage: stageConnected, socket: abnormal}, ReasonClosed},
		{"stream ended with 1000", outcome{stage: stageConnected, failed: true, socket: normal}, ReasonClosed},
		{"stream dropped", outcome{stage: stageConnected, failed: true, socket: abnormal}, ReasonNetwork},
		{"stream ended, no close event", outcome{stage: stageConnected, failed: true}, ReasonNetwork},
		{"keepalive unanswered", outcome{stage: stageConnected, failed: true, dead: true, socket: normal}, ReasonNetwork},
	} {
		if got := reasonFor(tc.o); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestConfigParse(t *testing.T) {
	f := newFixture(t)
	good := f.config("wss://connect.hsulab.net/v1/browser")
	p, err := good.parse()
	if err != nil {
		t.Fatalf("good config: %v", err)
	}
	if p.term != DefaultTerm || p.cols != 80 || p.rows != 24 || !p.terminalKey.Equal(f.terminalPub) {
		t.Fatalf("params %+v", p)
	}
	for _, ok := range []string{"ws://localhost:8080/v1/browser", "ws://127.0.0.1/v1/browser", "ws://[::1]:9/v1/browser"} {
		c := good
		c.RelayURL = ok
		if _, err := c.parse(); err != nil {
			t.Errorf("relay %s: %v", ok, err)
		}
	}
	c := good
	c.Cols, c.Rows = 0, 0
	if p, err := c.parse(); err != nil || p.cols != DefaultCols || p.rows != DefaultRows {
		t.Errorf("default size: %+v, %v", p, err)
	}

	other := newFixture(t)
	for name, mutate := range map[string]func(*Config){
		"ws to a remote host":    func(c *Config) { c.RelayURL = "ws://connect.hsulab.net/v1/browser" },
		"https relay":            func(c *Config) { c.RelayURL = "https://connect.hsulab.net/v1/browser" },
		"relay with credentials": func(c *Config) { c.RelayURL = "wss://u:p@connect.hsulab.net/v1/browser" },
		"user ID not a UUID":     func(c *Config) { c.UserID = "alice" },
		"empty grant":            func(c *Config) { c.GrantID = "" },
		"terminal key ID":        func(c *Config) { c.TerminalKeyID = policy.KeyIDFor(other.terminalPub) },
		"device proof without a terminal key": func(c *Config) {
			p, _ := policy.ParseRequesterProof([]byte(c.Proof))
			device, _ := policy.MarshalRequesterProof(policy.RequesterProof{Links: p.Links})
			c.Proof = string(device)
		},
		"proof of another terminal": func(c *Config) { c.Proof = string(other.proof) },
		"noise key not the proof's": func(c *Config) { c.NoisePublicKey = policy.EncodeBase64URL(other.browserNoise.Public) },
		"short target noise key":    func(c *Config) { c.TargetNoiseKey = "AAAA" },
		"machine key":               func(c *Config) { c.MachinePublicKey = "" },
		"ssh user":                  func(c *Config) { c.SSHUser = "root; rm" },
		"cert for another key":      func(c *Config) { c.SSHPublicKey = policy.EncodeBase64URL(other.userPub) },
		"plain key, not a cert":     func(c *Config) { c.SSHCertificate = string(ssh.MarshalAuthorizedKey(other.hostSigner.PublicKey())) },
		"two lines":                 func(c *Config) { c.SSHCertificate += c.SSHCertificate },
		"zero cols":                 func(c *Config) { c.Cols = 0 },
		"huge rows":                 func(c *Config) { c.Rows = 100000 },
		"term with spaces":          func(c *Config) { c.Term = "xterm 256" },
	} {
		c := good
		mutate(&c)
		if _, err := c.parse(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
