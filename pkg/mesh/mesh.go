// Package mesh binds authenticated WireGuard peers to their assigned addresses and paths.
package mesh

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const (
	// KeyType identifies a node-signed WireGuard binding.
	KeyType = "hsulab.mesh-key/1"
	// ProbeType identifies a node-signed response to a path challenge.
	ProbeType = "hsulab.mesh-probe/1"
)

var (
	v4       = netip.MustParsePrefix("10.77.0.0/16")
	v6       = netip.MustParsePrefix("fd68:7375:6c61::/112")
	reserved = netip.MustParsePrefix("10.77.0.0/24")
)

// NodeIP reports whether an address belongs to the ordinary node pool.
func NodeIP(ip netip.Addr) bool {
	if v6.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{10, 77, b[14], b[15]})
	}
	return v4.Contains(ip) && !reserved.Contains(ip) && ip != netip.AddrFrom4([4]byte{10, 77, 255, 255})
}

// ParseNodeIP reads an assigned IPv4 lease. Only the canonical spelling of an
// ordinary node address is accepted.
func ParseNodeIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() || ip.String() != s || !NodeIP(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

// Key is the signed public address binding. The enrollment and address assignment are independent pins.
type Key struct {
	Type      string           `json:"type"`
	Node      string           `json:"node"`
	IP        netip.Addr       `json:"ip"`
	PublicKey string           `json:"publicKey"`
	IssuedAt  policy.Timestamp `json:"issuedAt"`
	ExpiresAt policy.Timestamp `json:"expiresAt"`
}

// Binding is immutable after verification. Its zero value never matches.
type Binding struct {
	doc Key
	key [32]byte
}

// Node is the authenticated node ID.
func (b Binding) Node() string { return b.doc.Node }

// Valid checks the signed lifetime again on every use.
func (b Binding) Valid(now time.Time) bool {
	return b.doc.Node != "" && !now.Before(b.doc.IssuedAt.Time) && now.Before(b.doc.ExpiresAt.Time)
}

// Matches checks the authenticated peer key and the source of a decrypted packet together.
func (b Binding) Matches(ip netip.Addr, key [32]byte, now time.Time) bool {
	return b.Valid(now) && b.doc.IP == ip && b.key == key
}

// VerifyKey requires the exact address assigned to this pinned node by the local directory.
func VerifyKey(env policy.Envelope, pin policy.PinnedKey, node string, ip netip.Addr, now time.Time) (Binding, error) {
	if !NodeIP(ip) {
		return Binding{}, errors.New("invalid mesh node address")
	}
	return verifyBinding(env, pin, node, ip, now)
}

// EdgeIP returns the reserved address of a dedicated service, or an invalid
// address for any other kind. These addresses are never ordinary node leases.
func EdgeIP(kind string) netip.Addr {
	switch kind {
	case "gateway":
		return netip.AddrFrom4([4]byte{10, 77, 0, 2})
	case "web-terminal":
		return netip.AddrFrom4([4]byte{10, 77, 0, 3})
	default:
		return netip.Addr{}
	}
}

// VerifyEdgeKey requires the caller to supply the dedicated Ed25519 pin
// independently attested by Portal for this kind. Never use a machine pin
// or select the kind from the peer's signed document.
func VerifyEdgeKey(env policy.Envelope, pin policy.PinnedKey, kind string, now time.Time) (Binding, error) {
	ip := EdgeIP(kind)
	if !ip.IsValid() {
		return Binding{}, errors.New("invalid mesh edge kind")
	}
	return verifyBinding(env, pin, kind, ip, now)
}

func verifyBinding(env policy.Envelope, pin policy.PinnedKey, node string, ip netip.Addr, now time.Time) (Binding, error) {
	key, err := policy.NewEd25519Key(pin.Public)
	if err != nil || key.ID != pin.ID || key.Type != pin.Type || pin.Session != nil {
		return Binding{}, errors.New("invalid mesh signing key")
	}
	d, _, err := identity.Open[Key](env, identity.Authority{Keys: []policy.PinnedKey{pin}})
	if err != nil {
		return Binding{}, err
	}
	b := Binding{doc: d}
	if d.Type != KeyType || node != d.Node || ip != d.IP || !b.Valid(now) || d.ExpiresAt.Sub(d.IssuedAt.Time) > 30*24*time.Hour {
		return Binding{}, errors.New("invalid mesh binding")
	}
	raw, err := policy.DecodeBase64URL(d.PublicKey)
	if err != nil {
		return Binding{}, err
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return Binding{}, err
	}
	// X25519 accepts low-order points at parse time. Refuse them before installing a peer.
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Binding{}, err
	}
	if _, err = ephemeral.ECDH(pub); err != nil {
		return Binding{}, err
	}
	b.key = [32]byte(raw)
	return b, nil
}

// Probe binds an observed endpoint to a particular pair and challenge.
type Probe struct {
	Type     string         `json:"type"`
	From     string         `json:"from"`
	To       string         `json:"to"`
	Endpoint netip.AddrPort `json:"endpoint"`
	Nonce    string         `json:"nonce"`
}

// Challenge is owned by one outstanding path check.
type Challenge struct {
	expected Probe
	deadline time.Time
	used     atomic.Bool
}

// NewChallenge creates an unpredictable request for a single remote endpoint.
func NewChallenge(remote, local string, endpoint netip.AddrPort, deadline time.Time) *Challenge {
	var nonce [32]byte
	rand.Read(nonce[:])
	return &Challenge{expected: Probe{ProbeType, remote, local, endpoint, policy.EncodeBase64URL(nonce[:])}, deadline: deadline}
}

// Request returns a copy of the expected response fields.
func (c *Challenge) Request() Probe { return c.expected }

// Accept consumes a challenge only after authenticating the exact response.
func (c *Challenge) Accept(env policy.Envelope, pin policy.PinnedKey, now time.Time) bool {
	p, _, err := identity.Open[Probe](env, identity.Authority{Keys: []policy.PinnedKey{pin}})
	return err == nil && pin.Type == policy.KeyTypeEd25519 && p == c.expected && p.From != "" && p.To != "" && p.From != p.To && p.Endpoint.IsValid() && p.Endpoint.Port() != 0 && p.Endpoint.Addr().IsGlobalUnicast() && now.Before(c.deadline) && c.used.CompareAndSwap(false, true)
}

// Address returns the exact host route authenticated by the signed binding.
func (b Binding) Address() netip.Addr { return b.doc.IP }

// PublicKey returns a copy of the authenticated WireGuard public key.
func (b Binding) PublicKey() [32]byte { return b.key }

// Expires is the exclusive end of this binding's signed lifetime.
func (b Binding) Expires() time.Time { return b.doc.ExpiresAt.Time }
