package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
)

// Timing of a session.
const (
	// DialTimeout bounds opening the WebSocket.
	DialTimeout = 20 * time.Second
	// SSHHandshakeTimeout bounds the SSH handshake, authentication, pty and shell after Noise is up.
	SSHHandshakeTimeout = 20 * time.Second
	// KeepaliveInterval is how often the round trip is measured (keepalive@openssh.com, want-reply).
	KeepaliveInterval = 15 * time.Second
	// KeepaliveTimeout ends a session whose keepalive gets no reply: the socket is dead.
	KeepaliveTimeout = 30 * time.Second
	// settleTimeout is how long an ending session waits for the socket's close event, so a relay close
	// code that arrives just after the stream ended still names the reason.
	settleTimeout = time.Second
)

// Input limits. Writes before the shell is up are buffered up to PendingInputLimit bytes (typing during the
// handshake is kept); after that up to InputLimit bytes may wait for the SSH window (a large paste). A write
// that does not fit whole is dropped whole, so no key sequence is cut in half.
const (
	PendingInputLimit = 64 << 10
	InputLimit        = 4 << 20
)

// sshClientVersion is the SSH identification string the terminal sends.
const sshClientVersion = "SSH-2.0-HsuLab-Webterm"

// Session is one terminal: one WebSocket, one Noise stream, one SSH session with a pty and a shell.
// Write, Resize and Close never block, so they can be called from a JS event callback.
type Session struct {
	cfg  Config
	cb   Callbacks
	dial Dialer

	ctx        context.Context
	cancel     context.CancelFunc
	userClosed atomic.Bool
	done       chan struct{}

	input inputQueue

	sizeMu    sync.Mutex
	cols      int
	rows      int
	sizeReady chan struct{}

	eventMu sync.Mutex
	ended   bool
}

// Start begins connecting in a goroutine and returns at once. Callbacks get StateConnecting first.
func Start(cfg Config, cb Callbacks, dial Dialer) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		cfg: cfg, cb: cb, dial: dial, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		cols: cfg.Cols, rows: cfg.Rows, sizeReady: make(chan struct{}, 1),
	}
	s.input = inputQueue{limit: PendingInputLimit, ready: make(chan struct{}, 1)}
	go s.run()
	return s
}

// Write queues input for the remote shell (see PendingInputLimit and InputLimit).
func (s *Session) Write(p []byte) { s.input.push(p) }

// Resize sets the terminal size; it is sent as an SSH window-change (or used for the pty if the shell is
// not up yet). Sizes outside 1..4096 are ignored.
func (s *Session) Resize(cols, rows int) {
	if !validSize(cols, rows) {
		return
	}
	s.sizeMu.Lock()
	s.cols, s.rows = cols, rows
	s.sizeMu.Unlock()
	select {
	case s.sizeReady <- struct{}{}:
	default:
	}
}

// Close ends the session; the end reason is ReasonClosed. Safe to call more than once.
func (s *Session) Close() {
	s.userClosed.Store(true)
	s.cancel()
}

// Done is closed after the StateClosed event.
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) size() (cols, rows int) {
	s.sizeMu.Lock()
	defer s.sizeMu.Unlock()
	return s.cols, s.rows
}

func (s *Session) run() {
	defer close(s.done)
	defer s.cancel()
	s.emitState(StateConnecting, "")
	reason := s.connect()
	s.input.close()
	s.end(reason)
}

// connect runs the session to its end and returns the end reason.
func (s *Session) connect() string {
	p, err := s.cfg.parse()
	if err != nil {
		return ReasonInvalidConfig
	}
	if err := verifyGenesis(p); err != nil {
		return ReasonTargetUnverified
	}
	s.sizeMu.Lock()
	if s.cols == 0 && s.rows == 0 {
		s.cols, s.rows = p.cols, p.rows
	}
	s.sizeMu.Unlock()
	pinned, err := VerifyHostKeys(p.hostKeysDoc, p.machineID, p.machineKey, p.genesisKeyID)
	if errors.Is(err, ErrHostKeysUnsupported) {
		return ReasonHostKeysUnsupported
	}
	if err != nil {
		return ReasonHostKey
	}

	o := outcome{stage: stageSetup}
	dialCtx, cancelDial := context.WithTimeout(s.ctx, DialTimeout)
	t, err := s.dial(dialCtx, p.relayURL)
	cancelDial()
	if err != nil {
		o.userClosed = s.userClosed.Load()
		return reasonFor(o)
	}
	defer t.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = t.Close() })
	defer stop()

	var hostKeyRefused, dead atomic.Bool
	finish := func(failed bool) string {
		if failed && !s.userClosed.Load() {
			settle(t)
		}
		o.failed = failed
		o.userClosed = s.userClosed.Load()
		o.hostKey = hostKeyRefused.Load()
		o.dead = dead.Load()
		o.socket = t.CloseStatus()
		return reasonFor(o)
	}

	o.stage = stageHandshake
	client, sess, stdin, err := s.handshake(p, pinned, t, &hostKeyRefused)
	if err != nil {
		return finish(true)
	}
	defer client.Close()

	o.stage = stageConnected
	s.input.setLimit(InputLimit)
	s.emitState(StateConnected, "")

	connCtx, cancelConn := context.WithCancel(s.ctx)
	defer cancelConn()
	go s.pumpInput(connCtx, stdin)
	go s.pumpResize(connCtx, sess)
	go s.keepalive(connCtx, client, func() {
		dead.Store(true)
		_ = t.Close()
	})

	err = sess.Wait()
	var exit *ssh.ExitError
	return finish(err != nil && !errors.As(err, &exit))
}

// handshake runs the relay hello, the requester proof and Noise (clientstream.OpenBrowser), then SSH with
// the certificate, a pty and a shell. On error everything it opened is closed.
func (s *Session) handshake(p params, pinned []ssh.PublicKey, t Transport, hostKeyRefused *atomic.Bool) (*ssh.Client, *ssh.Session, io.WriteCloser, error) {
	req := clientstream.Request{
		Header:      clientstream.NewSSHHeader(p.userID, p.terminalKeyID, p.machineID, p.grantID, p.sshUser),
		Proof:       p.proof,
		Static:      staticKey{cb: s.cb, public: p.noisePublic},
		TargetNoise: p.targetNoise,
	}
	nc, err := clientstream.OpenBrowser(s.ctx, t, req, helloSigner{cb: s.cb, key: p.terminalKey})
	if err != nil {
		return nil, nil, nil, err
	}

	signer, err := newSSHSigner(s.cb, p.sshKey, p.sshCert)
	if err != nil {
		_ = nc.Close()
		return nil, nil, nil, err
	}
	check := HostKeyCallback(pinned)
	conf := &ssh.ClientConfig{
		User: p.sshUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(host string, addr net.Addr, key ssh.PublicKey) error {
			if err := check(host, addr, key); err != nil {
				hostKeyRefused.Store(true)
				return err
			}
			return nil
		},
		HostKeyAlgorithms: hostKeyAlgorithms(pinned),
		ClientVersion:     sshClientVersion,
	}
	timer := time.AfterFunc(SSHHandshakeTimeout, func() { _ = nc.Close() })
	defer timer.Stop()

	c, chans, reqs, err := ssh.NewClientConn(sshConn{nc}, p.machineID+":22", conf)
	if err != nil {
		_ = nc.Close()
		return nil, nil, nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	sess, stdin, err := s.openShell(client, p.term)
	if err != nil {
		_ = client.Close()
		return nil, nil, nil, err
	}
	return client, sess, stdin, nil
}

func (s *Session) openShell(client *ssh.Client, term string) (*ssh.Session, io.WriteCloser, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, nil, err
	}
	out := dataWriter{s}
	sess.Stdout, sess.Stderr = out, out
	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	cols, rows := s.size()
	if err := sess.RequestPty(term, rows, cols, modes); err != nil {
		return nil, nil, err
	}
	if err := sess.Shell(); err != nil {
		return nil, nil, err
	}
	return sess, stdin, nil
}

func (s *Session) pumpInput(ctx context.Context, stdin io.Writer) {
	for {
		data, ok := s.input.next(ctx)
		if !ok {
			return
		}
		if _, err := stdin.Write(data); err != nil {
			return
		}
	}
}

func (s *Session) pumpResize(ctx context.Context, sess *ssh.Session) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.sizeReady:
			cols, rows := s.size()
			if err := sess.WindowChange(rows, cols); err != nil {
				return
			}
		}
	}
}

// keepalive measures the round trip now and every KeepaliveInterval; a reply that takes longer than
// KeepaliveTimeout calls dead.
func (s *Session) keepalive(ctx context.Context, client *ssh.Client, dead func()) {
	ticker := time.NewTicker(KeepaliveInterval)
	defer ticker.Stop()
	for {
		start := time.Now()
		reply := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			reply <- err
		}()
		timeout := time.NewTimer(KeepaliveTimeout)
		select {
		case err := <-reply:
			timeout.Stop()
			if err != nil {
				return
			}
			s.emitLatency(time.Since(start))
		case <-timeout.C:
			dead()
			return
		case <-ctx.Done():
			timeout.Stop()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// settle waits briefly for the socket's close event.
func settle(t Transport) {
	deadline := time.Now().Add(settleTimeout)
	for !t.CloseStatus().Known && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *Session) emitState(state, detail string) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if !s.ended {
		s.cb.OnState(state, detail)
	}
}

func (s *Session) emitData(p []byte) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if !s.ended {
		s.cb.OnData(p)
	}
}

func (s *Session) emitLatency(d time.Duration) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if !s.ended {
		s.cb.OnLatency(d)
	}
}

func (s *Session) end(reason string) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if !s.ended {
		s.ended = true
		s.cb.OnState(StateClosed, reason)
	}
}

// dataWriter passes remote output (stdout and stderr) to OnData.
type dataWriter struct{ s *Session }

func (w dataWriter) Write(p []byte) (int, error) {
	w.s.emitData(bytes.Clone(p))
	return len(p), nil
}

// inputQueue holds input until the shell takes it.
type inputQueue struct {
	mu     sync.Mutex
	buf    []byte
	limit  int
	closed bool
	ready  chan struct{}
}

func (q *inputQueue) push(p []byte) {
	if len(p) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.buf)+len(p) > q.limit {
		return
	}
	q.buf = append(q.buf, p...)
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func (q *inputQueue) setLimit(n int) {
	q.mu.Lock()
	q.limit = n
	q.mu.Unlock()
}

func (q *inputQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.buf = nil
	q.mu.Unlock()
}

// next returns the queued input, waiting for some; ok is false once the queue or ctx is closed.
func (q *inputQueue) next(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		if len(q.buf) > 0 {
			out := q.buf
			q.buf = nil
			q.mu.Unlock()
			return out, true
		}
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, false
		case <-q.ready:
		}
	}
}

// sshConn gives the Noise stream the net.Conn methods ssh needs. Deadlines go to the whole stream; the
// stream has no addresses.
type sshConn struct{ *noise.Conn }

func (sshConn) LocalAddr() net.Addr                  { return streamAddr{} }
func (sshConn) RemoteAddr() net.Addr                 { return streamAddr{} }
func (c sshConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c sshConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type streamAddr struct{}

func (streamAddr) Network() string { return "hsulab-relay" }
func (streamAddr) String() string  { return "hsulab-relay" }
