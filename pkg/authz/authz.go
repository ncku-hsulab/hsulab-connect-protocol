// Package authz makes the target-side network, SSH account and DNS visibility decisions.
package authz

import (
	"net/netip"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Peer combines a verified key binding with locally authenticated directory facts.
// The machine kind is personal. Shared hosts must use the shared kind. User and roles
// are valid only on a device independently bound to its owner.
type Peer struct {
	Binding                   mesh.Binding
	ChainRootKeyID, DeviceKey string
	Kind, Owner, User         string
	Roles                     []string
	Revoked                   bool
}

// Packet describes an authenticated incoming packet. Account requests an additional
// SSH principal check after certificate validation, never inferred from TCP access.
type Packet struct {
	Source   netip.Addr
	Key      [32]byte
	Protocol string
	Port     uint16
	Account  string
	// ConnectCertificate is supplied only by the local SSH certificate verifier.
	ConnectCertificate bool
}

// Target is one immutable decision snapshot. Replace on revocation or membership change.
// LastUse is target-local and keyed by grant ID. Preserve it across policy versions.
type Target struct {
	machine, owner string
	grants         []docs.Grant
	Groups         []docs.VerifiedGroup
	LastUse        map[string]time.Time
	// Activity holds newer in-memory timestamps on the receiving node.
	Activity map[string]time.Time
	Revoked  map[string]bool
}

// NewTarget copies authenticated grants once, outside the packet path.
func NewTarget(p docs.VerifiedPolicy, owner string) Target {
	return Target{machine: p.Machine(), owner: owner, grants: p.Grants()}
}

// Machine identifies the target pinned by the verified policy.
func (t Target) Machine() string { return t.machine }

// Visible controls name resolution without refreshing idle timers.
func (t Target) Visible(p Peer, now time.Time) bool {
	return t.match(p, nil, now, false) != ""
}

// CanView includes status-only grants. It never authorizes DNS or packets.
func (t Target) CanView(p Peer, now time.Time) bool {
	return t.match(p, nil, now, true) != ""
}

// Authorize checks the WireGuard identity and the packet against the same grant.
func (t Target) Authorize(p Peer, q Packet, now time.Time) bool {
	return t.MatchedGrant(p, q, now) != ""
}

// MatchedGrant returns the grant to touch after accepting traffic, or empty on denial.
func (t Target) MatchedGrant(p Peer, q Packet, now time.Time) string {
	if !p.Binding.Matches(q.Source, q.Key, now) {
		return ""
	}
	return t.match(p, &q, now, false)
}

func (t Target) match(p Peer, q *Packet, now time.Time, statusOnly bool) string {
	if t.machine == "" || p.Revoked || !p.Binding.Valid(now) || p.Binding.Node() == t.machine {
		return ""
	}
	return t.matchPrincipal(p, p.Binding.Node(), q, now, statusOnly)
}

// DialGrant selects an existing grant to request a connection. Only the
// receiving end can authorize packets, after the signed key exchange.
func (t Target) DialGrant(p Peer, machine string, now time.Time) string {
	if machine == "" || machine == t.machine || t.machine == "" || p.Revoked {
		return ""
	}
	return t.matchPrincipal(p, machine, nil, now, false)
}

// AllowsDialGrant verifies a specific invitation when a person also belongs
// to an authorized role. Directory order need not match signed policy order.
func (t Target) AllowsDialGrant(p Peer, machine, grant string, now time.Time) bool {
	if grant == "" {
		return false
	}
	for i := range t.grants {
		if t.grants[i].ID == grant {
			t.grants = t.grants[i : i+1]
			return t.DialGrant(p, machine, now) == grant
		}
	}
	return false
}

func (t Target) matchPrincipal(p Peer, machine string, q *Packet, now time.Time, statusOnly bool) string {
	for _, g := range t.grants {
		if g.DeviceKey != "" && (p.Kind != "machine" || p.DeviceKey != g.DeviceKey) {
			continue
		}
		if !statusOnly && !g.Ports.All && len(g.Ports.Ranges) == 0 {
			continue
		}
		last := t.LastUse[g.ID]
		if used := t.Activity[g.ID]; used.After(last) {
			last = used
		}
		if t.Revoked[g.ID] || !t.principal(p, machine, g.Grantee) || !active(g, last, now) {
			continue
		}
		if q == nil || allows(g, *q) {
			return g.ID
		}
	}
	return ""
}

func (t Target) principal(p Peer, machine string, g docs.Grantee) bool {
	switch g.Type {
	case "owner-machines":
		return p.Kind == "machine" && t.owner != "" && p.Owner == t.owner
	case "user":
		return p.Kind == "machine" && p.Owner == p.User && p.User == g.ID && g.ChainRootKeyID == p.ChainRootKeyID
	case "role":
		return p.Kind == "machine" && p.Owner == p.User && p.User != "" && slices.Contains(p.Roles, g.ID)
	case "group":
		if p.Kind != "machine" && p.Kind != "shared" {
			return false
		}
		for _, group := range t.Groups {
			if group.Includes(g.ID, machine, t.machine) {
				return true
			}
		}
	case "web-terminal", "gateway":
		return p.Kind == g.Type
	}
	return false
}

func active(g docs.Grant, last, now time.Time) bool {
	if now.Before(g.StartsAt.Time) || !policy.GrantActive(g.ExpiresAt, now) || last.After(now) {
		return false
	}
	if g.IdleExpiry == 0 {
		return true
	}
	if last.Before(g.StartsAt.Time) {
		last = g.StartsAt.Time
	}
	return now.Unix()-last.Unix() < int64(g.IdleExpiry)*86400
}

func allows(g docs.Grant, q Packet) bool {
	if q.Account != "" && (!q.ConnectCertificate || q.Protocol != "TCP" || q.Port != 22 || !slices.Contains(g.SSHAccounts, q.Account)) {
		return false
	}
	if q.Protocol == "ICMP_ECHO" {
		return g.Ports.All && q.Port == 0
	}
	if (q.Protocol != "TCP" && q.Protocol != "UDP") || q.Port == 0 {
		return false
	}
	if g.Ports.All {
		return true
	}
	for _, r := range g.Ports.Ranges {
		if r.Proto == q.Protocol && q.Port >= r.From && q.Port <= r.To {
			return true
		}
	}
	return false
}
