package platform

import (
	"errors"
	"testing"
	"time"
)

func TestParseProcMountsNetwork(t *testing.T) {
	mounts := `/dev/vda1 / ext4 rw,relatime 0 0
proc /proc proc rw 0 0
nas01:/exports/builds /mnt/builds nfs4 rw,hard,vers=4.2 0 0
//files/Team\040Share /mnt/team cifs rw,vers=3.1.1 0 0
mount0 /Users/alex virtiofs rw 0 0
user@host:/srv /home/me/remote fuse.sshfs rw 0 0
tmpfs /run tmpfs rw 0 0
nas01:/exports/builds /mnt/builds nfs4 rw 0 0
`
	ms := ParseProcMountsNetwork([]byte(mounts))
	want := [][3]string{
		{"nfs", "nas01:/exports/builds", "/mnt/builds"},
		{"smb", "//files/Team Share", "/mnt/team"},
		{"virtiofs", "mount0", "/Users/alex"},
		{"sshfs", "user@host:/srv", "/home/me/remote"},
	}
	if len(ms) != len(want) {
		t.Fatalf("got %+v", ms)
	}
	for i, w := range want {
		if ms[i].Type != w[0] || ms[i].Source != w[1] || ms[i].Mount != w[2] {
			t.Errorf("%d: %+v, want %v", i, ms[i], w)
		}
	}
	if NetFSType("smbfs") != "smb" || NetFSType("afpfs") != "afp" || NetFSType("apfs") != "" {
		t.Error("macOS type names")
	}
}

func TestProbeMountsHungShare(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	size := func(path string) (int64, int64, error) {
		switch path {
		case "/mnt/hung":
			<-release // like a hard NFS mount whose server is gone
			return 0, 0, nil
		case "/mnt/gone":
			return 0, 0, errors.New("stale file handle")
		}
		return 100, 40, nil
	}
	ms := ParseProcMountsNetwork([]byte("a:/x /mnt/ok nfs rw 0 0\nb:/y /mnt/hung nfs rw 0 0\nc:/z /mnt/gone nfs rw 0 0\n"))
	start := time.Now()
	ProbeMounts(ms, size)
	if d := time.Since(start); d > mountProbeTimeout+time.Second {
		t.Fatalf("probing took %v", d)
	}
	if ms[0].NotResponding || *ms[0].TotalBytes != 100 || *ms[0].FreeBytes != 40 {
		t.Fatalf("ok mount: %+v", ms[0])
	}
	if !ms[1].NotResponding || ms[1].TotalBytes != nil {
		t.Fatalf("hung mount: %+v", ms[1])
	}
	if ms[2].NotResponding || ms[2].TotalBytes != nil {
		t.Fatalf("erroring mount: %+v", ms[2])
	}
	// Still stuck: the next collection doesn't start another probe and returns at once.
	again := ParseProcMountsNetwork([]byte("b:/y /mnt/hung nfs rw 0 0\n"))
	start = time.Now()
	ProbeMounts(again, size)
	if time.Since(start) > 100*time.Millisecond || !again[0].NotResponding {
		t.Fatalf("second probe of a hung mount: %+v after %v", again[0], time.Since(start))
	}
}

func TestRouteSourceIP(t *testing.T) {
	// Reaching loopback goes out through loopback.
	if ip := RouteSourceIP("udp4", "127.0.0.1:9"); ip == nil || !ip.IsLoopback() {
		t.Fatalf("got %v", ip)
	}
}

func TestParseProcMountsAutofs(t *testing.T) {
	in := "sysfs /sys sysfs rw 0 0\n" +
		"systemd-1 /proc/sys/fs/binfmt_misc autofs rw,fd=29 0 0\n" +
		"/etc/auto.misc /mnt/auto\\040share autofs rw 0 0\n" +
		"192.0.2.10:/export /mnt/nfs nfs4 rw 0 0\n"
	got := ParseProcMountsAutofs([]byte(in))
	if len(got) != 2 || got[0] != "/proc/sys/fs/binfmt_misc" || got[1] != "/mnt/auto share" {
		t.Fatalf("%q", got)
	}
}
