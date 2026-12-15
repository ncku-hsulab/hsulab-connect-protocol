// Package docs verifies Connect 2 policy and membership chains against local trust anchors.
package docs

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const (
	// PolicyType is the grant-based policy format.
	PolicyType = "hsulab.machine-policy/2"
	// GroupType is the signed membership format.
	GroupType = "hsulab.machine-group/1"
)

// Head is the last accepted version and JCS payload hash for this object.
type Head struct {
	Version uint64
	Hash    string
}

func (h Head) next(v uint64, prev string) bool {
	return v != 0 && v == h.Version+1 && prev == h.Hash && (h.Version == 0) == (h.Hash == "")
}

// Grantee names a principal, group or dedicated ingress.
type Grantee struct {
	ChainRootKeyID string `json:"chainRootKeyId,omitempty"`
	Type           string `json:"type"`
	ID             string `json:"id,omitempty"`
}

// Range is an inclusive TCP or UDP interval.
type Range struct {
	Proto string `json:"proto"`
	From  uint16 `json:"from"`
	To    uint16 `json:"to"`
}

// Ports is exactly "all" or a list of ranges. An empty list grants status only.
type Ports struct {
	All    bool
	Ranges []Range
}

// MarshalJSON refuses ambiguous or missing selections.
func (p Ports) MarshalJSON() ([]byte, error) {
	if p.All && p.Ranges == nil {
		return []byte(`"all"`), nil
	}
	if p.All || p.Ranges == nil {
		return nil, errors.New("invalid port selection")
	}
	return json.Marshal(p.Ranges)
}

// UnmarshalJSON decodes the protocol union. Open verifies the complete typed round trip.
func (p *Ports) UnmarshalJSON(raw []byte) error {
	*p = Ports{}
	if string(raw) == `"all"` {
		p.All = true
		return nil
	}
	return json.Unmarshal(raw, &p.Ranges)
}

// Grant binds an authorization to its original activation time across policy updates.
type Grant struct {
	DeviceKey   string            `json:"deviceKey,omitempty"`
	ID          string            `json:"id"`
	Grantee     Grantee           `json:"grantee"`
	Ports       Ports             `json:"ports"`
	SSHAccounts []string          `json:"sshAccounts,omitempty"`
	StartsAt    policy.Timestamp  `json:"startsAt"`
	ExpiresAt   *policy.Timestamp `json:"expiresAt,omitempty"`
	IdleExpiry  uint32            `json:"idleExpiry,omitempty"`
}

// DefaultGrant initializes the enrollment defaults before review and signing.
func DefaultGrant(id string, who Grantee, ports Ports, start time.Time) Grant {
	g := Grant{ID: id, Grantee: who, Ports: ports, StartsAt: policy.NewTimestamp(start)}
	switch who.Type {
	case "user", "role", "group":
		g.IdleExpiry = 30
	case "owner-machines":
		g.Ports = Ports{All: true}
	}
	return g
}

func (g Grant) valid() bool {
	if (g.Grantee.Type == "user") != (g.Grantee.ChainRootKeyID != "") {
		return false
	}
	switch g.Grantee.Type {
	case "owner-machines", "gateway", "web-terminal":
		if g.Grantee.ID != "" {
			return false
		}
	case "user", "role", "group":
		if g.Grantee.ID == "" {
			return false
		}
	default:
		return false
	}
	ssh := g.Ports.All
	for _, r := range g.Ports.Ranges {
		if (r.Proto != "TCP" && r.Proto != "UDP") || r.From == 0 || r.From > r.To {
			return false
		}
		ssh = ssh || (r.Proto == "TCP" && r.From <= 22 && 22 <= r.To)
	}
	for _, account := range g.SSHAccounts {
		if !policy.ValidAccount(account) {
			return false
		}
	}
	return g.ID != "" && !g.StartsAt.IsZero() && policy.GrantActive(g.ExpiresAt, g.StartsAt.Time) &&
		(len(g.SSHAccounts) == 0 || ssh && distinct(g.SSHAccounts))
}

func distinct(ids []string) bool {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// Enrollment binds a machine to its name, kind and authority.
type Enrollment struct {
	KeyID string `json:"keyId"`
	Owner string `json:"owner"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	// LeasedAddress is only read so that documents signed while the owner
	// still confirmed the address keep their hash. It decides nothing: the
	// current lease arrives with the view and the machine signs it itself.
	LeasedAddress netip.Addr `json:"address,omitzero"`
}

// Policy is the signed network authorization for one machine.
type Policy struct {
	Type       string      `json:"type"`
	Machine    string      `json:"machine"`
	Version    uint64      `json:"version"`
	PrevHash   string      `json:"prevHash,omitempty"`
	Grants     []Grant     `json:"grants"`
	Enrollment *Enrollment `json:"enrollment,omitempty"`
	Salt       string      `json:"salt,omitempty"`
}

// VerifiedPolicy exposes only read-only access to authenticated state.
type VerifiedPolicy struct {
	doc  Policy
	head Head
}

// Head returns the next update's required predecessor.
func (v VerifiedPolicy) Head() Head { return v.head }

// Machine returns the target machine ID.
func (v VerifiedPolicy) Machine() string { return v.doc.Machine }

// Enrollment returns a copy, or zero for grants-only drafts.
func (v VerifiedPolicy) Enrollment() Enrollment {
	if v.doc.Enrollment == nil {
		return Enrollment{}
	}
	return *v.doc.Enrollment
}

// Grants returns an isolated copy for compiling a target's authorization table.
func (v VerifiedPolicy) Grants() []Grant {
	out := slices.Clone(v.doc.Grants)
	for i, g := range out {
		out[i].Ports.Ranges = slices.Clone(g.Ports.Ranges)
		out[i].SSHAccounts = slices.Clone(g.SSHAccounts)
		if g.ExpiresAt != nil {
			t := *g.ExpiresAt
			out[i].ExpiresAt = &t
		}
	}
	return out
}

// VerifyPolicy accepts a genesis or a single successor signed by an authorized human.
func VerifyPolicy(env policy.Envelope, human identity.Authority, machine string, last Head) (VerifiedPolicy, error) {
	d, hash, err := openPolicy(env, human)
	if err != nil {
		return VerifiedPolicy{}, err
	}
	if machine == "" || d.Machine != machine || d.Type != PolicyType || !last.next(d.Version, d.PrevHash) || d.Grants == nil {
		return VerifiedPolicy{}, errors.New("invalid policy chain")
	}
	ids := map[string]bool{}
	for _, g := range d.Grants {
		if ids[g.ID] || !g.valid() {
			return VerifiedPolicy{}, errors.New("invalid grant")
		}
		ids[g.ID] = true
	}
	return VerifiedPolicy{d, Head{d.Version, hash}}, nil
}

// Group is a signed set of machine IDs.
type Group struct {
	Type     string   `json:"type"`
	GroupID  string   `json:"groupId"`
	Name     string   `json:"name"`
	Version  uint64   `json:"version"`
	PrevHash string   `json:"prevHash,omitempty"`
	Members  []string `json:"members"`
	Signers  []string `json:"signers"`
}

// VerifiedGroup is an authenticated membership list.
type VerifiedGroup struct {
	doc  Group
	head Head
}

// Head returns the group's current chain position.
func (v VerifiedGroup) Head() Head { return v.head }

// Includes requires both source and target membership.
func (v VerifiedGroup) Includes(id, src, dst string) bool {
	return id != "" && id == v.doc.GroupID && slices.Contains(v.doc.Members, src) && slices.Contains(v.doc.Members, dst)
}

// VerifyGroup uses current administrators pinned by the caller, never the advertised signers.
func VerifyGroup(env policy.Envelope, admins identity.Authority, id string, last Head) (VerifiedGroup, error) {
	d, hash, err := openDurable[Group](env, admins)
	if err != nil {
		return VerifiedGroup{}, err
	}
	if id == "" || d.GroupID != id || d.Type != GroupType || d.Name == "" || !last.next(d.Version, d.PrevHash) || d.Members == nil || !distinct(d.Members) || len(d.Signers) == 0 || !distinct(d.Signers) {
		return VerifiedGroup{}, errors.New("invalid group chain")
	}
	for _, sig := range env.Signatures {
		if !slices.Contains(d.Signers, sig.KeyID) {
			return VerifiedGroup{}, errors.New("unlisted group signer")
		}
	}
	return VerifiedGroup{d, Head{d.Version, hash}}, nil
}

// A stored chain must remain verifiable after the browser has signed out.
// Session delegations expire even when attached as an unused extra proof.
func openDurable[T any](env policy.Envelope, a identity.Authority) (T, string, error) {
	var zero T
	for _, sig := range env.Signatures {
		if sig.Type != policy.KeyTypeEd25519 && sig.Type != policy.KeyTypeWebAuthn {
			return zero, "", errors.New("direct Passkey or CLI signature required")
		}
	}
	for _, proof := range env.Chains {
		if proof.Delegation != nil {
			return zero, "", errors.New("session delegation in durable document")
		}
	}
	return identity.Open[T](env, a)
}
