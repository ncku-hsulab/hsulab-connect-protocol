package core

import (
	"slices"
	"testing"
	"time"
)

// run starts a session against r and returns it with its recorded callbacks.
func run(t *testing.T, f *fixture, cfg Config) (*Session, *goCallbacks) {
	t.Helper()
	cb := newGoCallbacks(f)
	s := Start(cfg, cb, dialHost)
	t.Cleanup(func() {
		s.Close()
		<-s.Done()
	})
	return s, cb
}

func waitDone(t *testing.T, s *Session) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end")
	}
}

func TestSessionEndToEnd(t *testing.T) {
	f := newFixture(t)
	r := newFakeRelay(t, f, nil)
	s, cb := run(t, f, r.config())

	// Typed before the shell is up: buffered, then delivered.
	s.Write([]byte("early\n"))
	cb.waitState(t, StateConnected)
	cb.waitData(t, "early\n")

	s.Write([]byte("hello\n"))
	cb.waitData(t, "hello\n")

	s.Resize(132, 40)
	waitFor(t, "window-change", func() bool {
		_, resizes, _ := r.state()
		return hasSize(resizes, 132, 40)
	})
	cb.waitUntil(t, "latency", func() bool { return cb.latency >= 1 })

	pty, _, shells := r.state()
	if pty.Term != DefaultTerm || pty.Columns != 80 || pty.Rows != 24 || shells != 1 {
		t.Fatalf("pty %+v, shells %d", pty, shells)
	}

	s.Write([]byte("exit\n"))
	waitDone(t, s)
	if got := cb.snapshot(); !slices.Equal(got, []string{StateConnecting, StateConnected, "closed:closed"}) {
		t.Fatalf("states %v", got)
	}
	// Calls after the end are harmless.
	s.Write([]byte("late"))
	s.Resize(10, 10)
	s.Close()
}

func TestSessionResizeBeforeConnectedSizesThePty(t *testing.T) {
	f := newFixture(t)
	r := newFakeRelay(t, f, nil)
	s, cb := run(t, f, r.config())
	s.Resize(100, 50)
	cb.waitState(t, StateConnected)
	waitFor(t, "pty", func() bool {
		pty, resizes, _ := r.state()
		return (pty.Columns == 100 && pty.Rows == 50) || hasSize(resizes, 100, 50)
	})
}

func TestSessionCloseByPage(t *testing.T) {
	f := newFixture(t)
	r := newFakeRelay(t, f, nil)
	s, cb := run(t, f, r.config())
	cb.waitState(t, StateConnected)
	s.Close()
	s.Close()
	waitDone(t, s)
	if got := cb.snapshot(); got[len(got)-1] != "closed:closed" {
		t.Fatalf("states %v", got)
	}
}

func TestSessionCloseWhileConnecting(t *testing.T) {
	f := newFixture(t)
	r := newFakeRelay(t, f, nil)
	s, cb := run(t, f, r.config())
	s.Close()
	waitDone(t, s)
	if got := cb.snapshot(); got[len(got)-1] != "closed:closed" {
		t.Fatalf("states %v", got)
	}
}

func TestSessionEndReasons(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*fakeRelay)
		want      string
		connected bool
	}{
		{"relay refuses the hello", func(r *fakeRelay) { r.refuseHello = "browser_key_closed" }, "browser_key_closed", false},
		{"relay refuses after the splice", func(r *fakeRelay) { r.refuseTarget = "target_offline" }, "target_offline", false},
		{"malformed refusal code", func(r *fakeRelay) { r.refuseHello = "Not A Code!" }, ReasonRefused, false},
		{"host key not pinned", func(r *fakeRelay) { r.hostSigner = sshSigner(t) }, ReasonHostKey, false},
		{"certificate from another CA", func(r *fakeRelay) { r.ca = sshSigner(t).PublicKey() }, ReasonHandshake, false},
		{"socket dropped", func(r *fakeRelay) { r.dropAfterShell = true }, ReasonNetwork, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			r := newFakeRelay(t, f, tc.configure)
			s, cb := run(t, f, r.config())
			waitDone(t, s)
			got := cb.snapshot()
			if got[len(got)-1] != StateClosed+":"+tc.want {
				t.Fatalf("states %v, want end %q", got, tc.want)
			}
			if slices.Contains(got, StateConnected) != tc.connected {
				t.Fatalf("states %v, connected want %v", got, tc.connected)
			}
		})
	}
}

func TestSessionInvalidConfigAndUnreachableRelay(t *testing.T) {
	f := newFixture(t)

	bad := f.config("ws://relay.example/v1/browser")
	s, cb := run(t, f, bad)
	waitDone(t, s)
	if got := cb.snapshot(); !slices.Equal(got, []string{StateConnecting, "closed:invalid_config"}) {
		t.Fatalf("states %v", got)
	}

	other := newFixture(t)
	wrongDoc := f.config("ws://127.0.0.1:1/v1/browser")
	wrongDoc.HostKeys = string(other.hostKeys)
	s, cb = run(t, f, wrongDoc)
	waitDone(t, s)
	if got := cb.snapshot(); got[len(got)-1] != "closed:host_key" {
		t.Fatalf("states %v", got)
	}

	s, cb = run(t, f, f.config("ws://127.0.0.1:1/v1/browser"))
	waitDone(t, s)
	if got := cb.snapshot(); got[len(got)-1] != "closed:network" {
		t.Fatalf("states %v", got)
	}
}

func (r *fakeRelay) config() Config { return r.f.config(r.url()) }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hasSize(resizes []windowChange, cols, rows uint32) bool {
	return slices.ContainsFunc(resizes, func(w windowChange) bool { return w.Columns == cols && w.Rows == rows })
}
