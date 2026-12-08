package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// fakeRelay is the relay's browser endpoint and the target machine in one: it checks the hello like the
// relay, then answers the Noise handshake and runs an SSH server like hsulabd and sshd.
type fakeRelay struct {
	t *testing.T
	f *fixture

	// refuseHello closes with 4403 and this code after the hello; refuseTarget after the proof.
	refuseHello, refuseTarget string
	// dropAfterShell drops the TCP connection without a close frame once the shell runs.
	dropAfterShell bool
	hostSigner     ssh.Signer
	ca             ssh.PublicKey

	mu      sync.Mutex
	pty     ptyRequest
	resizes []windowChange
	shells  int

	srv *httptest.Server
}

type ptyRequest struct {
	Term                         string
	Columns, Rows, Width, Height uint32
	Modes                        string
}

type windowChange struct{ Columns, Rows, Width, Height uint32 }

func newFakeRelay(t *testing.T, f *fixture, configure func(*fakeRelay)) *fakeRelay {
	t.Helper()
	r := &fakeRelay{t: t, f: f, hostSigner: f.hostSigner, ca: f.caSigner.PublicKey()}
	if configure != nil {
		configure(r)
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRelay) url() string { return "ws" + strings.TrimPrefix(r.srv.URL, "http") + "/v1/browser" }

func (r *fakeRelay) serve(w http.ResponseWriter, req *http.Request) {
	c, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	ctx := context.Background()
	nc := websocket.NetConn(ctx, c, websocket.MessageBinary)
	defer nc.Close()

	nonce := make([]byte, clientstream.BrowserNonceSize)
	_, _ = rand.Read(nonce)
	if err := clientstream.WriteBrowserChallenge(nc, &controlv1.BrowserChallenge{Nonce: nonce, ServerTimeUnixMs: time.Now().UnixMilli()}); err != nil {
		return
	}
	hello, err := clientstream.ReadBrowserHello(nc)
	if err != nil || clientstream.VerifyBrowserHello(hello, nonce, r.f.terminalPub) != nil {
		_ = c.Close(CloseRefused, "browser_hello_invalid")
		return
	}
	if hello.GetHeader().GetTargetMachineId() != testMachineID {
		_ = c.Close(CloseRefused, "browser_machine_mismatch")
		return
	}
	if r.refuseHello != "" {
		_ = c.Close(CloseRefused, r.refuseHello)
		return
	}
	// The relay sets the requester from the terminal key; the target sees no machine ID.
	header := hello.GetHeader()
	header.Requester = &controlv1.Requester{UserId: testUserID, DeviceKeyId: hello.GetTerminalKeyId()}
	header.TargetMachineId = ""

	proof, err := clientstream.ReadRequesterProof(nc)
	if err != nil || proof.Terminal == nil {
		_ = c.Close(CloseRefused, "requester_proof_invalid")
		return
	}
	if r.refuseTarget != "" {
		_ = c.Close(CloseRefused, r.refuseTarget)
		return
	}
	prologue, err := clientstream.Prologue(header)
	if err != nil {
		return
	}
	conn, err := noise.Respond(ctx, halfStream{nc}, r.f.targetNoise, prologue, func(static []byte) error {
		if !bytes.Equal(static, r.f.browserNoise.Public) {
			return errors.New("noise key is not the terminal key's")
		}
		return nil
	})
	if err != nil {
		return
	}
	r.serveSSH(conn, func() { _ = c.CloseNow() })
	_ = c.Close(websocket.StatusNormalClosure, "")
}

// serveSSH runs an SSH server on conn that accepts certificates from the test CA. The shell echoes its
// input and exits with status 0 on a line "exit". With dropAfterShell it calls drop instead.
func (r *fakeRelay) serveSSH(conn *noise.Conn, drop func()) {
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool {
		return bytes.Equal(k.Marshal(), r.ca.Marshal())
	}}
	conf := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	conf.AddHostKey(r.hostSigner)
	sc, chans, reqs, err := ssh.NewServerConn(sshConn{conn}, conf)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, chReqs, err := nch.Accept()
		if err != nil {
			return
		}
		shell := make(chan struct{})
		go r.sessionRequests(chReqs, shell)
		select {
		case <-shell:
		case <-time.After(10 * time.Second):
			return
		}
		if r.dropAfterShell {
			drop()
			return
		}
		echo(ch)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		_ = ch.Close()
		return
	}
}

func (r *fakeRelay) sessionRequests(reqs <-chan *ssh.Request, shell chan<- struct{}) {
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			ok := ssh.Unmarshal(req.Payload, &p) == nil
			r.mu.Lock()
			r.pty = p
			r.mu.Unlock()
			_ = req.Reply(ok, nil)
		case "shell":
			r.mu.Lock()
			r.shells++
			r.mu.Unlock()
			_ = req.Reply(true, nil)
			close(shell)
		case "window-change":
			var w windowChange
			if ssh.Unmarshal(req.Payload, &w) == nil {
				r.mu.Lock()
				r.resizes = append(r.resizes, w)
				r.mu.Unlock()
			}
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// echo copies input back until a line "exit".
func echo(ch ssh.Channel) {
	var line []byte
	buf := make([]byte, 4096)
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			_, _ = ch.Write(buf[:n])
			line = append(line, buf[:n]...)
			if bytes.Contains(line, []byte("exit\n")) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *fakeRelay) state() (ptyRequest, []windowChange, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pty, append([]windowChange(nil), r.resizes...), r.shells
}

// halfStream gives a WebSocket net.Conn the half-close noise.Stream asks for (a no-op here).
type halfStream struct{ net.Conn }

func (halfStream) CloseWrite() error { return nil }
