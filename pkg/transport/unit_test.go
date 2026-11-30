package transport

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackoffSequenceAndReset(t *testing.T) {
	b := &Backoff{Rand: func() float64 { return 1 }}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 32, 32}
	for i, w := range want {
		got := b.Next()
		if got != w*time.Second {
			t.Fatalf("delay %d = %v, want %v", i, got, w*time.Second)
		}
	}
	b.Connected(time.Minute)
	if b.Attempts() == 0 {
		t.Fatal("backoff reset after a short connection")
	}
	b.Connected(ReconnectResetAfter)
	if got := b.Next(); got != time.Second {
		t.Fatalf("after a stable connection the delay is %v, want 1s", got)
	}
}

func TestBackoffJitterStaysInEqualJitterRange(t *testing.T) {
	low := &Backoff{Rand: func() float64 { return 0 }}
	high := &Backoff{Rand: func() float64 { return 0.999999 }}
	for range 10 {
		l, h := low.Next(), high.Next()
		if l < 0 || h > ReconnectBackoffMax {
			t.Fatalf("delay out of range: %v %v", l, h)
		}
	}
	// Default randomness: every delay is in [base/2, base].
	var b Backoff
	for i := range 8 {
		base := min(ReconnectBackoffMin<<i, ReconnectBackoffMax)
		d := b.Next()
		if d < base/2 || d > base {
			t.Fatalf("attempt %d: delay %v not in [%v, %v]", i, d, base/2, base)
		}
	}
}

func TestPathMemoryPersistsAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.json")
	m, err := OpenPathMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	m.Remember("en0 192.168.1.0/24", KindTCP)
	m.Remember("en1 10.0.0.0/8", KindWS)
	m.Remember("bogus", Kind("udp"))
	if err := m.Err(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %v, want 0600", info.Mode().Perm())
	}

	reopened, err := OpenPathMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := reopened.Preferred("en0 192.168.1.0/24"); !ok || k != KindTCP {
		t.Fatalf("reopened kind = %q,%v", k, ok)
	}
	if _, ok := reopened.Preferred("bogus"); ok {
		t.Fatal("invalid entry was stored")
	}
}

func TestPathMemoryCorruptFileIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := OpenPathMemory(path)
	if err == nil {
		t.Fatal("corrupt cache reported no error")
	}
	if _, ok := m.Preferred("anything"); ok {
		t.Fatal("corrupt cache contributed entries")
	}
	m.Remember("net", KindQUIC)
	if k, ok := m.Preferred("net"); !ok || k != KindQUIC {
		t.Fatal("memory unusable after a corrupt cache")
	}
}

func TestLocalNetworkKeyNamesRoute(t *testing.T) {
	key, err := LocalNetworkKey(context.Background(), "127.0.0.1:443")
	if err != nil {
		t.Skipf("no loopback route in this environment: %v", err)
	}
	if key == "" {
		t.Fatal("empty network key")
	}
}
