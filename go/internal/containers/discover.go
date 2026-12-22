package containers

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

// candidate is a socket that may have an engine behind it.
type candidate struct {
	path     string
	user     string // owner, for a user's own engine
	provider string // orbstack, colima, … (part of the id when not the default)
	rootless bool
}

// candidates lists the places Docker and Podman put their API sockets.
// Root (the agent) can connect to every user's socket.
func candidates(goos string, glob func(string) ([]string, error)) []candidate {
	var out []candidate
	add := func(c candidate) { out = append(out, c) }
	switch goos {
	case "linux":
		add(candidate{path: "/var/run/docker.sock"})
		add(candidate{path: "/run/docker.sock"})
		add(candidate{path: "/run/podman/podman.sock"})
		for _, pattern := range []string{"/run/user/*/docker.sock", "/run/user/*/podman/podman.sock"} {
			paths, _ := glob(pattern)
			for _, p := range paths {
				uid := strings.Split(strings.TrimPrefix(p, "/run/user/"), "/")[0]
				add(candidate{path: p, user: userName(uid), rootless: true})
			}
		}
	case "darwin":
		add(candidate{path: "/var/run/docker.sock"})
		for _, g := range []struct{ pattern, provider string }{
			{"/Users/*/.docker/run/docker.sock", ""},
			{"/Users/*/.orbstack/run/docker.sock", "orbstack"},
			{"/Users/*/.colima/*/docker.sock", "colima"},
			{"/Users/*/.rd/docker.sock", "rancher"},
			{"/Users/*/.local/share/containers/podman/machine/podman.sock", ""},
			{"/Users/*/.local/share/containers/podman/machine/*/podman.sock", ""},
		} {
			paths, _ := glob(g.pattern)
			for _, p := range paths {
				parts := strings.Split(p, "/")
				if len(parts) < 3 {
					continue
				}
				add(candidate{path: p, user: parts[2], provider: g.provider})
			}
		}
	}
	return out
}

func userName(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return uid
}

// engineID names an engine: "docker", "podman", "docker@alex",
// "docker@alex.orbstack". Characters outside the id's alphabet become "_".
func engineID(kind string, c candidate) string {
	if c.user == "" {
		return kind
	}
	s := c.user
	if c.provider != "" {
		s += "." + c.provider
	}
	b := []byte(s)
	for i, ch := range b {
		ok := ch == '_' || ch == '.' || ch == '-' || ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
		if !ok || (i == 0 && (ch == '.' || ch == '-')) {
			b[i] = '_'
		}
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return kind + "@" + string(b)
}

// isSocket: the path exists and is a socket (after symlinks).
func isSocket(p string) (resolved string, ok bool) {
	st, err := os.Stat(p)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return "", false
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r, true
	}
	return p, true
}

var goos = runtime.GOOS
