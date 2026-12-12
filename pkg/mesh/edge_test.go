package mesh

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestVerifyEdgeKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	doc := Key{Type: KeyType, PublicKey: policy.EncodeBase64URL(wg.PublicKey().Bytes()), IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour))}
	sign := func(d Key) policy.Envelope {
		t.Helper()
		data, e := jcs.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		sig, e := policy.SignEd25519(pin, priv, data)
		if e != nil {
			t.Fatal(e)
		}
		return policy.NewEnvelope(data, sig)
	}
	for kind, ip := range map[string]string{"gateway": "10.77.0.2", "web-terminal": "10.77.0.3"} {
		d := doc
		d.Node, d.IP = kind, netip.MustParseAddr(ip)
		env := sign(d)
		b, e := VerifyEdgeKey(env, pin, kind, now)
		if e != nil || b.Node() != kind || b.Address() != d.IP || b.PublicKey() != [32]byte(wg.PublicKey().Bytes()) {
			t.Fatalf("invalid binding for %s: %v", kind, e)
		}
		if _, e = VerifyKey(env, pin, kind, d.IP, now); e == nil || NodeIP(d.IP) {
			t.Fatal("ordinary node used an edge address")
		}
	}
	doc.Node, doc.IP = "gateway", EdgeIP("gateway")
	tampered := sign(doc)
	tampered.Signatures[0].Signature = policy.EncodeBase64URL(make([]byte, ed25519.SignatureSize))
	if _, err := VerifyEdgeKey(tampered, pin, "gateway", now); err == nil {
		t.Fatal("accepted a forged edge binding")
	}
	reject := func(d Key, p policy.PinnedKey, kind string, at time.Time) {
		t.Helper()
		if _, err := VerifyEdgeKey(sign(d), p, kind, at); err == nil {
			t.Fatalf("accepted invalid %s binding", kind)
		}
	}
	if EdgeIP("machine").IsValid() {
		t.Fatal("unknown edge has a reserved address")
	}
	reject(doc, pin, "machine", now)
	reject(doc, pin, "web-terminal", now)
	reject(doc, pin, "gateway", now.Add(time.Hour))
	reject(doc, pin, "gateway", now.Add(-time.Second))
	wrong := pin
	wrong.Session = &policy.SessionGrant{}
	reject(doc, wrong, "gateway", now)
	wrong = pin
	wrong.Public = nil
	reject(doc, wrong, "gateway", now)
	d := doc
	d.IP = EdgeIP("web-terminal")
	reject(d, pin, "gateway", now)
	d.IP = netip.MustParseAddr("10.77.1.1")
	reject(d, pin, "gateway", now)
	d = doc
	d.Node = "web-terminal"
	reject(d, pin, "gateway", now)
	d = doc
	d.ExpiresAt = policy.NewTimestamp(now.Add(31 * 24 * time.Hour))
	reject(d, pin, "gateway", now)
	d = doc
	d.PublicKey = policy.EncodeBase64URL(make([]byte, 32))
	reject(d, pin, "gateway", now)
}
