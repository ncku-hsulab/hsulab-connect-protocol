package docs

import (
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestDraftGrant(t *testing.T) {
	now := time.Unix(1800000000, 0)
	until := policy.NewTimestamp(now.Add(time.Hour))
	old := policy.Grant{ID: "id", Grantee: policy.Grantee{Type: "user", ID: "user", ChainRootKeyID: "root"}, Permissions: []string{"VIEW"}, DeviceKey: "device", ExpiresAt: &until}
	services := []policy.Service{{Protocol: "HTTP", Port: 8888}}
	g, err := DraftGrant(old, services, nil, now)
	if err != nil || g.Ports.All || g.Ports.Ranges == nil || len(g.Ports.Ranges) > 0 || g.DeviceKey != old.DeviceKey || g.Grantee.ChainRootKeyID != "root" || g.IdleExpiry != 30 || !g.ExpiresAt.Equal(until.Time) {
		t.Fatal("VIEW changed", err)
	}
	old.Permissions = []string{"FORWARD", "SSH"}
	old.SSHAccounts = []string{"guest"}
	if _, err = DraftGrant(old, services, []string{"root"}, now); err == nil {
		t.Fatal("account expansion")
	}
	g, err = DraftGrant(old, services, []string{"guest"}, now)
	if err != nil || len(g.Ports.Ranges) != 2 || g.Ports.Ranges[0] != (Range{"TCP", 8888, 8888}) || g.Ports.Ranges[1].From != 22 {
		t.Fatal("incorrect ranges", err)
	}
	if _, err = DraftGrant(old, services, []string{"guest"}, until.Time); err == nil {
		t.Fatal("expired grant")
	}
}
