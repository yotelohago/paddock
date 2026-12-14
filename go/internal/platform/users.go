package platform

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Local login accounts (for choosing who an SSH key is installed for): root
// and regular users, not system or service accounts, and not accounts that
// can't log in (nologin/false shells).

func loginShell(shell string) bool {
	return shell != "" && !strings.HasSuffix(shell, "/nologin") && !strings.HasSuffix(shell, "/false") && shell != "/usr/bin/true"
}

// ParsePasswd parses /etc/passwd and /etc/group: root, uids ≥ minUID, and
// accounts with a home under /home/ (some have lower uids, e.g. created by
// Lima or migrated from macOS), all with a login shell; admin = member of
// sudo, wheel or admin (or root).
func ParsePasswd(passwd, group []byte, minUID int) []protocol.LocalUser {
	admins := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(group))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "wheel" || f[0] == "admin") {
			for _, u := range strings.Split(f[3], ",") {
				if u = strings.TrimSpace(u); u != "" {
					admins[u] = true
				}
			}
		}
	}
	var out []protocol.LocalUser
	sc = bufio.NewScanner(bytes.NewReader(passwd))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) != 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		regular := uid == 0 || (uid >= minUID && uid != 65534) || strings.HasPrefix(f[5], "/home/")
		if err != nil || !regular || !loginShell(f[6]) {
			continue
		}
		out = append(out, protocol.LocalUser{Name: f[0], UID: uid, FullName: strings.Split(f[4], ",")[0], Home: f[5], Shell: f[6],
			Admin: uid == 0 || admins[f[0]]})
	}
	return sortUsers(out)
}

// ParseDsclUsers parses `dscl . -readall /Users UniqueID UserShell
// NFSHomeDirectory RealName` (records separated by "-" lines); admins come
// from the admin group's members.
func ParseDsclUsers(out []byte, adminMembers []string) []protocol.LocalUser {
	admins := map[string]bool{}
	for _, a := range adminMembers {
		admins[a] = true
	}
	var users []protocol.LocalUser
	var cur map[string]string
	var lastKey string
	flush := func() {
		if cur == nil {
			return
		}
		name := cur["RecordName"]
		uid, err := strconv.Atoi(cur["UniqueID"])
		if err == nil && name != "" && !strings.HasPrefix(name, "_") && uid >= 500 && loginShell(cur["UserShell"]) {
			users = append(users, protocol.LocalUser{Name: strings.Fields(name)[0], UID: uid, FullName: cur["RealName"],
				Home: cur["NFSHomeDirectory"], Shell: cur["UserShell"], Admin: admins[strings.Fields(name)[0]]})
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "-" {
			flush()
			continue
		}
		if cur == nil {
			cur = map[string]string{}
		}
		if strings.HasPrefix(line, " ") && lastKey != "" { // multi-line value
			if cur[lastKey] == "" {
				cur[lastKey] = strings.TrimSpace(line)
			}
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			lastKey = k
			cur[k] = strings.TrimSpace(v)
		}
	}
	flush()
	return sortUsers(users)
}

func sortUsers(u []protocol.LocalUser) []protocol.LocalUser {
	sort.Slice(u, func(i, j int) bool { return u[i].Name < u[j].Name })
	return u
}
