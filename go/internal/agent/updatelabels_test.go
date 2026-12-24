//go:build !readonly

package agent

import (
	"slices"
	"strings"
	"testing"
)

// Update labels become package-manager arguments run as root: none may be
// an option (apt's -oDPkg::Pre-Invoke=… runs a command).
func TestCheckUpdateLabels(t *testing.T) {
	for _, l := range []string{"openssl", "libc6:amd64", "python3.12", "g++", "linux-image-6.8.0-51-generic", "kernel-core", "@base"} {
		if err := checkUpdateLabels("linux", []string{l}); err != nil {
			t.Errorf("linux %q: %v", l, err)
		}
	}
	for _, l := range []string{"macOS Sequoia 15.2-24C101", "Command Line Tools for Xcode-16.2", "Safari18.2VenturaAuto-18.2"} {
		if err := checkUpdateLabels("darwin", []string{l}); err != nil {
			t.Errorf("darwin %q: %v", l, err)
		}
	}
	for _, l := range []string{"-oDPkg::Pre-Invoke=touch /tmp/x", "--allow-downgrades", "-y", " openssl", "openssl=1.0", "../x.deb",
		"/tmp/x.rpm", "https://example.com/x.deb", "two words", "a\nb", ""} {
		if err := checkUpdateLabels("linux", []string{"openssl", l}); err == nil {
			t.Errorf("linux %q accepted", l)
		}
	}
	for _, l := range []string{"--all", "-i", " macOS", "macOS 15 ", "a\x00b"} {
		if err := checkUpdateLabels("darwin", []string{l}); err == nil {
			t.Errorf("darwin %q accepted", l)
		}
	}
}

// Where the package manager takes "--", the packages follow it.
func TestInstallArgvEndsOptions(t *testing.T) {
	only := func(tool string) func(string) bool { return func(n string) bool { return n == tool } }
	for tool, want := range map[string]string{
		"apt-get": "apt-get -y -o Dpkg::Options::=--force-confold install --only-upgrade -- openssl",
		"apk":     "apk upgrade --no-interactive -- openssl",
		"pacman":  "pacman -S --noconfirm --needed -- openssl",
	} {
		argv, _ := installArgv("linux", only(tool), []string{"openssl"}, false, false)
		if got := strings.Join(argv, " "); got != want {
			t.Errorf("%s: %q", tool, got)
		}
	}
	if argv, _ := installArgv("darwin", only(""), []string{"macOS Sequoia 15.2-24C101"}, false, true); !slices.Equal(argv,
		[]string{"softwareupdate", "--install", "--agree-to-license", "macOS Sequoia 15.2-24C101", "--restart"}) {
		t.Errorf("darwin: %q", argv)
	}
}
