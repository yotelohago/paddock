package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
)

func gatherInstallFacts(f *installFacts) {
	f.Container = inContainer()
	// Root can write anywhere except on a read-only filesystem (EROFS): the
	// binary's folder (a --read-only container) or the binary itself (a
	// read-only mount of the host's binary in a writable folder).
	if f.Exe != "" && (syscall.Access(filepath.Dir(f.Exe), 2 /* W_OK */) != nil || syscall.Access(f.Exe, 2) != nil) {
		f.BinaryReadOnly = true
	}
	if f.Exe != linuxPackageBin {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	owned := func(name string, args ...string) bool {
		out, err := platform.Run(ctx, "", name, args...)
		return err == nil && bytes.Contains(out, []byte("paddock"))
	}
	switch {
	case owned("dpkg-query", "-S", linuxPackageBin):
		f.PackageOwner = "deb"
		if repoConfigured(append(globFiles("/etc/apt/sources.list.d/*"), "/etc/apt/sources.list")) {
			f.RepoManager = "apt"
		}
	case owned("rpm", "-qf", linuxPackageBin):
		f.PackageOwner = "rpm"
		switch {
		case repoConfigured(globFiles("/etc/zypp/repos.d/*.repo")):
			f.RepoManager = "zypper"
		case repoConfigured(globFiles("/etc/yum.repos.d/*.repo")):
			f.RepoManager = "dnf"
			if _, err := platform.LookPath("dnf"); err != nil {
				f.RepoManager = "yum"
			}
		}
	case owned("apk", "info", "--who-owns", linuxPackageBin):
		f.PackageOwner = "apk"
		if repoConfigured([]string{"/etc/apk/repositories"}) {
			f.RepoManager = "apk"
		}
	}
}

// inContainer: Docker, Podman, containerd, LXC or systemd-nspawn.
func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil {
		for _, kv := range bytes.Split(b, []byte{0}) {
			if bytes.HasPrefix(kv, []byte("container=")) {
				return true
			}
		}
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(b)
		for _, k := range []string{"/docker", "/kubepods", "/libpod", "/containerd", "/lxc/"} {
			if strings.Contains(s, k) {
				return true
			}
		}
	}
	return false
}

func globFiles(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	return m
}

// repoConfigured: a package source points at the Paddock package repository
// (docs/install.md). Those installs are updated by the package manager.
func repoConfigured(files []string) bool {
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if !strings.HasPrefix(l, "#") && strings.Contains(l, "paddock-packages") {
				return true
			}
		}
	}
	return false
}
