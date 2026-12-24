//go:build windows

package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// reachesNetworkShare: looking path up would make this machine connect to
// another one. The agent runs as LocalSystem, which offers the machine's
// credentials to any SMB server it connects to, so an unsigned watch from the
// hub must not name one: a UNC or device path (\\server\share,
// //server/share, \\?\UNC\…, \\.\…), a network drive, or a link (symlink,
// junction, other reparse point) on the way to one. Links are followed one
// component at a time, each checked before anything behind it is looked up;
// a reparse point whose target can't be read is refused rather than entered.
func reachesNetworkShare(path string) bool {
	return reachesShare(path, 0)
}

func reachesShare(path string, hops int) bool {
	if uncOrDevice(path) {
		return true
	}
	// Win32 resolves ".." by text before the filesystem sees the path, so
	// C:\a\missing\..\link must be walked as C:\a\link.
	if path = filepath.Clean(path); uncOrDevice(path) {
		return true
	}
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' {
		// Relative, or rooted on the current drive: Win32 resolves it the same
		// way, lexically, against the agent's working directory.
		abs, err := filepath.Abs(path)
		if err != nil || filepath.VolumeName(abs) == "" {
			return true
		}
		return reachesShare(abs, hops)
	}
	if remoteDrive(vol) {
		return true
	}
	rest := strings.FieldsFunc(path[len(vol):], func(r rune) bool { return r == '\\' || r == '/' })
	cur := vol + `\`
	for len(rest) > 0 {
		next := filepath.Join(cur, rest[0])
		rest = rest[1:]
		fi, err := os.Lstat(next)
		if err != nil {
			return false // missing or unreadable: checkFile reports it
		}
		if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return true
		}
		target, err := os.Readlink(next)
		if err != nil {
			return true // a reparse point that can't be followed: don't look behind it
		}
		if uncOrDevice(target) {
			return true
		}
		if filepath.VolumeName(target) == "" {
			target = filepath.Join(cur, target)
		}
		return reachesShare(filepath.Join(append([]string{target}, rest...)...), hops)
	}
	return false
}

// uncOrDevice: \\server\share, //server/share, \\?\…, \\.\… or an NT path (\??\…).
func uncOrDevice(p string) bool {
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `\??\`)
}

// remoteDrive: the drive letter is a network drive (mapped for every session,
// or by subst onto a share).
func remoteDrive(vol string) bool {
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return true
	}
	return windows.GetDriveType(root) == windows.DRIVE_REMOTE
}
