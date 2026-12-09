package policy

import (
	"encoding/json"
	"slices"
	"testing"
)

func adminDoc(accounts []string, tunnel bool) MachinePolicy {
	return MachinePolicy{
		SSH:           SSHPolicy{Enabled: true, PortalCert: true, AccountMap: []AccountMap{}, SharedServer: SharedServer{Groups: []string{}}},
		AdminsAllowed: AdminsAllowed{Tunnel: tunnel, SSHAccounts: accounts},
		Services:      []Service{{Name: "web", Protocol: "HTTP", Port: 8080}},
		Grants:        []Grant{},
	}
}

func TestAdminAccessOfOldPolicies(t *testing.T) {
	// A LAB policy signed as ["root"] reads as admin SSH with root; a personal [] reads as off; tunnel alone is only forward.
	lab := AdminAccessOf(adminDoc([]string{"root"}, false))
	if !lab.Root || len(lab.Accounts) != 0 || !lab.AdminSSH() || lab.Forward {
		t.Fatalf("lab %+v", lab)
	}
	personal := AdminAccessOf(adminDoc([]string{}, false))
	if personal.Root || personal.AdminSSH() || personal.Forward {
		t.Fatalf("personal %+v", personal)
	}
	tunnel := AdminAccessOf(adminDoc([]string{}, true))
	if tunnel.AdminSSH() || tunnel.Root || !tunnel.Forward {
		t.Fatalf("tunnel only %+v", tunnel)
	}
}

// Each control changes its own field and leaves every other byte of the document as it was.
func TestAdminSettersChangeOneField(t *testing.T) {
	base := adminDoc([]string{"bob", "root"}, true)
	canon := func(d MachinePolicy) MachinePolicy {
		d.AdminsAllowed = AdminsAllowed{}
		return d
	}
	baseJSON, _ := json.Marshal(canon(base))
	check := func(name string, d MachinePolicy, accounts []string, tunnel bool) {
		t.Helper()
		got, _ := json.Marshal(canon(d))
		if string(got) != string(baseJSON) {
			t.Fatalf("%s changed another field", name)
		}
		if !slices.Equal(d.AdminsAllowed.SSHAccounts, accounts) || d.AdminsAllowed.Tunnel != tunnel {
			t.Fatalf("%s: %v %v", name, d.AdminsAllowed.SSHAccounts, d.AdminsAllowed.Tunnel)
		}
	}
	d := base
	d.AdminsAllowed.SSHAccounts = slices.Clone(base.AdminsAllowed.SSHAccounts)
	SetAdminRoot(&d, false)
	check("root off", d, []string{"bob"}, true)
	SetAdminRoot(&d, true)
	check("root on", d, []string{"bob", "root"}, true)
	SetAdminForward(&d, false)
	check("forward off", d, []string{"bob", "root"}, false)
	SetAdminAccounts(&d, []string{"alice", "root", "alice"})
	check("accounts", d, []string{"alice", "root"}, false)
	SetAdminAccounts(&d, nil)
	check("accounts off keeps root", d, []string{"root"}, false)
	SetAdminRoot(&d, false)
	check("root only, then off", d, []string{}, false)
	if AdminAccessOf(d).AdminSSH() {
		t.Fatal("closing the only account must leave admin SSH off, with no account put in its place")
	}
}

// Turning root on or forward on is high risk (a gained account or tunnel); turning either off is not.
func TestAdminChangesRisk(t *testing.T) {
	prev := adminDoc([]string{"bob"}, false)
	next := adminDoc([]string{"bob"}, false)
	next.AdminsAllowed.SSHAccounts = slices.Clone(prev.AdminsAllowed.SSHAccounts)
	SetAdminRoot(&next, true)
	if !HighRisk(&prev, next) {
		t.Fatal("root on must be high risk")
	}
	if HighRisk(&next, prev) {
		t.Fatal("root off must not be high risk")
	}
	fwd := adminDoc([]string{"bob"}, false)
	SetAdminForward(&fwd, true)
	if !HighRisk(&prev, fwd) || HighRisk(&fwd, prev) {
		t.Fatal("forward on is high risk, off is not")
	}
}
