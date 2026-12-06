package policy

import "slices"

// reservedAccounts never map by the same-name default: system and service accounts that exist on most
// Linux and macOS machines. A machine also refuses any account its system marks as a system account
// (uid below 1000 on Linux, below 500 or a leading "_" on macOS); only it can check that.
var reservedAccounts = []string{
	"root", "toor", "admin", "administrator", "daemon", "bin", "sys", "sync", "games", "man", "lp",
	"mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "nogroup",
	"sshd", "messagebus", "syslog", "systemd-network", "systemd-resolve", "systemd-timesync",
	"_apt", "polkitd", "operator", "guest",
}

// DefaultSSHAccount is the same-name default (同名帳號): a person with SSH access whom the account map
// does not name logs in as the local account with their Portal username. ok is false when the username
// cannot be one: not a portable POSIX account name, a leading "_", or a reserved account. An explicit
// account-map entry for the person replaces the default.
func DefaultSSHAccount(username string) (string, bool) {
	if !accountPattern.MatchString(username) || username[0] == '_' || slices.Contains(reservedAccounts, username) {
		return "", false
	}
	return username, true
}

// MappedSSHAccounts returns the accounts the account map gives one user chain (user grantees only).
func MappedSSHAccounts(doc MachinePolicy, userID, chainRootKeyID string) []string {
	var out []string
	for _, m := range doc.SSH.AccountMap {
		if m.Grantee.Type != "user" || m.Grantee.ID != userID || m.Grantee.ChainRootKeyID != chainRootKeyID {
			continue
		}
		for _, a := range m.Accounts {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}
