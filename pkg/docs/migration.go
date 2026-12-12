package docs

import (
	"errors"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// DraftGrant converts one active, already reduced v1 grant for human review.
// It cannot sign anything. Callers must supply the actual resolved SSH account
// set, including local account restrictions, rather than guessing from a username.
func DraftGrant(old policy.Grant, services []policy.Service, accounts []string, now time.Time) (Grant, error) {
	if !policy.GrantActive(old.ExpiresAt, now) || len(old.Permissions) == 0 {
		return Grant{}, errors.New("inactive grant")
	}
	who := Grantee{Type: old.Grantee.Type, ID: old.Grantee.ID, ChainRootKeyID: old.Grantee.ChainRootKeyID}
	g := DefaultGrant(old.ID, who, Ports{Ranges: []Range{}}, now)
	g.DeviceKey = old.DeviceKey
	if old.ExpiresAt != nil {
		expiry := *old.ExpiresAt
		g.ExpiresAt = &expiry
	}
	add := func(proto string, port uint16) {
		r := Range{Proto: proto, From: port, To: port}
		if !slices.Contains(g.Ports.Ranges, r) {
			g.Ports.Ranges = append(g.Ports.Ranges, r)
		}
	}
	for _, permission := range old.Permissions {
		switch permission {
		case "VIEW":
		case "FORWARD":
			for _, s := range services {
				proto := s.Protocol
				if proto == "HTTP" {
					proto = "TCP"
				}
				if s.Port < 1 || s.Port > 65535 {
					return Grant{}, errors.New("invalid service port")
				}
				add(proto, uint16(s.Port))
			}
		case policy.PermSSH:
			if len(accounts) == 0 {
				return Grant{}, errors.New("resolve SSH accounts before signing")
			}
			for _, name := range accounts {
				if len(old.SSHAccounts) > 0 && !slices.Contains(old.SSHAccounts, name) {
					return Grant{}, errors.New("SSH account outside prior grant")
				}
			}
			g.SSHAccounts = slices.Clone(accounts)
			add("TCP", 22)
		default:
			return Grant{}, errors.New("unknown permission")
		}
	}
	if !g.valid() {
		return Grant{}, errors.New("invalid migration draft")
	}
	return g, nil
}
