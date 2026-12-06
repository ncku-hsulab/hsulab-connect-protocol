package policy

import "testing"

func TestDefaultSSHAccount(t *testing.T) {
	for name, want := range map[string]bool{
		"alice": true, "henry753951": true, "a_b-c": true,
		"root": false, "nobody": false, "admin": false, "_spotlight": false, "Alice": false,
		"a.b": false, "1alice": false, "": false, "averyveryveryveryverylongusername1": false,
	} {
		got, ok := DefaultSSHAccount(name)
		if ok != want || (ok && got != name) {
			t.Errorf("DefaultSSHAccount(%q) = %q, %v; want ok %v", name, got, ok, want)
		}
	}
}

func TestMappedSSHAccounts(t *testing.T) {
	doc := MachinePolicy{SSH: SSHPolicy{AccountMap: []AccountMap{
		{Grantee: Grantee{Type: "user", ID: "u1", ChainRootKeyID: "r1"}, Accounts: []string{"alice", "shared"}},
		{Grantee: Grantee{Type: "user", ID: "u1", ChainRootKeyID: "other"}, Accounts: []string{"root"}},
		{Grantee: Grantee{Type: "role", ID: "u1"}, Accounts: []string{"lab"}},
		{Grantee: Grantee{Type: "user", ID: "u1", ChainRootKeyID: "r1"}, Accounts: []string{"alice"}},
	}}}
	got := MappedSSHAccounts(doc, "u1", "r1")
	if len(got) != 2 || got[0] != "alice" || got[1] != "shared" {
		t.Fatalf("mapped = %v", got)
	}
}
