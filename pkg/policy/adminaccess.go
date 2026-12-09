package policy

import "slices"

// RootAccount is the local account that the root switch controls. Administrators log in as root only when the signed
// policy lists it in adminsAllowed.sshAccounts (v0.20.0). Nothing else implies it.
const RootAccount = "root"

// AdminAccess is the one reading of adminsAllowed that every client uses: the four controls of a machine's
// administrator access map onto existing fields only, and each is changed alone.
//
//   - SSH (the machine's SSH switch) is ssh.enabled. It is not an administrator field; it is listed so a client shows
//     the dependency.
//   - Accounts (允許 Portal 管理員 SSH) are adminsAllowed.sshAccounts without root. Admin SSH is on when the list
//     holds any account, root included.
//   - Root (允許管理員以 root 登入) is root in adminsAllowed.sshAccounts.
//   - Forward (允許管理員連到已發布服務) is adminsAllowed.tunnel. It never gives SSH, and SSH never gives it.
type AdminAccess struct {
	SSH      bool
	Accounts []string
	Root     bool
	Forward  bool
}

// AdminAccessOf reads the administrator controls of a policy.
func AdminAccessOf(doc MachinePolicy) AdminAccess {
	out := AdminAccess{SSH: doc.SSH.Enabled, Accounts: []string{}, Forward: doc.AdminsAllowed.Tunnel}
	for _, a := range doc.AdminsAllowed.SSHAccounts {
		switch {
		case a == RootAccount:
			out.Root = true
		case !slices.Contains(out.Accounts, a):
			out.Accounts = append(out.Accounts, a)
		}
	}
	return out
}

// AdminSSH reports whether administrators may log in as any account.
func (a AdminAccess) AdminSSH() bool { return len(a.Accounts) > 0 || a.Root }

// SetAdminAccounts replaces the administrators' non-root accounts and keeps root and the tunnel as they are. root in
// accounts is ignored: only SetAdminRoot changes it.
func SetAdminAccounts(doc *MachinePolicy, accounts []string) {
	next := []string{}
	for _, a := range accounts {
		if a != RootAccount && !slices.Contains(next, a) {
			next = append(next, a)
		}
	}
	if slices.Contains(doc.AdminsAllowed.SSHAccounts, RootAccount) {
		next = append(next, RootAccount)
	}
	doc.AdminsAllowed.SSHAccounts = next
}

// SetAdminRoot adds or removes root from the administrators' accounts and keeps the other accounts and the tunnel.
// Removing root from a list that holds only root leaves it empty: administrators then have no account, and no other
// account is put in its place.
func SetAdminRoot(doc *MachinePolicy, on bool) {
	next := []string{}
	for _, a := range doc.AdminsAllowed.SSHAccounts {
		if a != RootAccount {
			next = append(next, a)
		}
	}
	if on {
		next = append(next, RootAccount)
	}
	doc.AdminsAllowed.SSHAccounts = next
}

// SetAdminForward turns the administrators' access to published services on or off and keeps their SSH accounts.
func SetAdminForward(doc *MachinePolicy, on bool) {
	doc.AdminsAllowed.Tunnel = on
}

// ValidAccount reports whether a is a portable local account name, the rule every account field of a policy follows.
func ValidAccount(a string) bool { return accountPattern.MatchString(a) }
