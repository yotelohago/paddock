package platform

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// netFSTypes maps filesystem type names (Linux /proc/mounts, macOS
// f_fstypename) to the type Paddock shows.
var netFSTypes = map[string]string{
	"nfs": "nfs", "nfs4": "nfs",
	"cifs": "smb", "smb3": "smb", "smbfs": "smb",
	"afpfs":  "afp",
	"webdav": "webdav", "davfs": "webdav", "fuse.davfs2": "webdav",
	"fuse.sshfs": "sshfs", "sshfs": "sshfs",
	"9p": "9p", "virtiofs": "virtiofs",
	"ceph": "ceph", "fuse.ceph": "ceph", "glusterfs": "glusterfs", "fuse.glusterfs": "glusterfs",
	"lustre": "other", "beegfs": "other", "gpfs": "other", "afs": "other",
	"fuse.s3fs": "fuse", "fuse.rclone": "fuse", "fuse.gcsfuse": "fuse",
}

// NetFSType returns the display type for a network filesystem, or "".
func NetFSType(fstype string) string { return netFSTypes[strings.ToLower(fstype)] }

// ParseProcMountsNetwork lists the network mounts in /proc/mounts.
func ParseProcMountsNetwork(b []byte) []protocol.NetworkMount {
	var out []protocol.NetworkMount
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		typ := NetFSType(f[2])
		mount := unescapeMount(f[1])
		if typ == "" || seen[mount] {
			continue
		}
		seen[mount] = true
		out = append(out, protocol.NetworkMount{Type: typ, Source: unescapeMount(f[0]), Mount: mount})
	}
	return out
}

// unescapeMount decodes the octal escapes /proc/mounts uses (\040 = space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				sb.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// A hung network mount blocks statfs (often forever, for "hard" NFS mounts).
// Sizes are read in a goroutine with a deadline; while a probe of a mount is
// still stuck, later collections don't start another one and report the mount
// as not responding straight away.
const mountProbeTimeout = 3 * time.Second

var (
	probeMu  sync.Mutex
	inflight = map[string]bool{}
)

// ProbeMounts fills sizes, marking mounts that don't answer in time.
func ProbeMounts(ms []protocol.NetworkMount, size func(path string) (total, free int64, err error)) {
	var wg sync.WaitGroup
	for i := range ms {
		m := &ms[i]
		probeMu.Lock()
		busy := inflight[m.Mount]
		if !busy {
			inflight[m.Mount] = true
		}
		probeMu.Unlock()
		if busy {
			m.NotResponding = true
			continue
		}
		type res struct {
			total, free int64
			err         error
		}
		ch := make(chan res, 1)
		go func(path string) {
			t, f, err := size(path)
			probeMu.Lock()
			delete(inflight, path)
			probeMu.Unlock()
			ch <- res{t, f, err}
		}(m.Mount)
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case r := <-ch:
				if r.err == nil {
					m.TotalBytes, m.FreeBytes = &r.total, &r.free
				}
			case <-time.After(mountProbeTimeout):
				m.NotResponding = true
			}
		}()
	}
	wg.Wait()
}

// ParseProcMountsAutofs lists the autofs mount points in /proc/mounts
// (the automounter's maps and systemd automount units).
func ParseProcMountsAutofs(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "autofs" {
			out = append(out, unescapeMount(f[1]))
		}
	}
	return out
}
