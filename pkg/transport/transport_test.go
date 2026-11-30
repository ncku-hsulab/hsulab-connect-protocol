package transport

import (
	"crypto/tls"
	"testing"

	"go.uber.org/goleak"
)

// testServerName is the TLS server name used by the client-side configuration tests.
const testServerName = "relay.test"

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestTLSConfigRules(t *testing.T) {
	if _, err := clientTLSConfig(&tls.Config{InsecureSkipVerify: true}, Target{Host: testServerName}); err == nil {
		t.Fatal("InsecureSkipVerify was accepted")
	}
	if _, err := clientTLSConfig(nil, Target{}); err == nil {
		t.Fatal("empty host was accepted")
	}
	base := &tls.Config{}
	cfg, err := clientTLSConfig(base, Target{Host: testServerName})
	if err != nil {
		t.Fatal(err)
	}
	if base.ServerName != "" || base.NextProtos != nil {
		t.Fatal("base config was modified")
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ServerName != testServerName || cfg.NextProtos[0] != ALPN {
		t.Fatalf("unexpected client config: %+v", cfg)
	}
}
