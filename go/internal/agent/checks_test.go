package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "out.csv")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-3 * time.Hour)
	os.Chtimes(f, old, old)
	os.Chtimes(dir, old, old)
	now := time.Now()
	if st := checkFile(f, now); !st.Exists || st.Folder || st.AgeSec < 3*3600-5 || st.AgeSec > 3*3600+5 {
		t.Fatalf("file: %+v", st)
	}
	// A folder's age is its newest entry's.
	if st := checkFile(dir, now); !st.Folder || st.AgeSec < 3*3600-5 {
		t.Fatalf("old folder: %+v", st)
	}
	os.WriteFile(filepath.Join(dir, "new.csv"), []byte("y"), 0o600)
	if st := checkFile(dir, time.Now()); st.AgeSec > 5 {
		t.Fatalf("folder with a new file: %+v", st)
	}
	if st := checkFile(filepath.Join(dir, "missing"), now); st.Exists || st.AgeSec != protocol.MissingFileAgeSec {
		t.Fatalf("missing: %+v", st)
	}
}

func TestCheckPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if st := checkPort(context.Background(), port); !st.Open {
		t.Fatalf("open port: %+v", st)
	}
	l.Close()
	if st := checkPort(context.Background(), port); st.Open {
		t.Fatalf("closed port: %+v", st)
	}
}

func TestSetChecksFilters(t *testing.T) {
	var w serviceWatch
	w.setChecks([]protocol.WatchFile{{Path: "/var/log/x"}, {Path: "relative/x"}, {Path: "/var/log/x"}, {Path: `C:\Data\out`}},
		[]protocol.WatchPort{{Port: 80}, {Port: 0}, {Port: 70000}, {Port: 80}})
	if len(w.files) != 2 || len(w.ports) != 1 {
		t.Fatalf("files %+v ports %+v", w.files, w.ports)
	}
}

// A path on a hung network mount can't hold the heartbeat: it's reported
// as not responding, and while its check is stuck no other one starts.
func TestProbeFilesTimeoutAndInflight(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	calls := map[string]int{}
	old := checkFileFn
	checkFileFn = func(path string, now time.Time) protocol.FileState {
		mu.Lock()
		calls[path]++
		mu.Unlock()
		if path == "/hung/share/out.csv" {
			<-release
		}
		return protocol.FileState{Path: path, Exists: true}
	}
	t.Cleanup(func() { checkFileFn = old })
	files := []protocol.WatchFile{{Path: "/hung/share/out.csv"}, {Path: "/var/log/ok"}}
	for i := 0; i < 3; i++ {
		start := time.Now()
		got := probeFiles(files, time.Now(), 100*time.Millisecond)
		if time.Since(start) > 2*time.Second {
			t.Fatal("a hung path held the check")
		}
		if got[0].Error != errNotResponding || !got[1].Exists || got[1].Error != "" {
			t.Fatalf("%+v", got)
		}
	}
	mu.Lock()
	if calls["/hung/share/out.csv"] != 1 || calls["/var/log/ok"] != 3 {
		t.Fatalf("calls %v", calls)
	}
	mu.Unlock()
	close(release)
	waitFor := time.Now().Add(2 * time.Second)
	for {
		fileProbeMu.Lock()
		n := len(fileInflight)
		fileProbeMu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(waitFor) {
			t.Fatal("the stuck check never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := probeFiles(files, time.Now(), time.Second); !got[0].Exists {
		t.Fatalf("after it answers: %+v", got[0])
	}
}

// Paths that would make the machine mount something (the automounter's
// /net/<host>, any autofs mount point, a symlink leading there) are never
// looked up.
func TestProbeFilesRefusesAutomounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("automounts are Unix only; Windows: TestProbeFilesRefusesNetworkShares")
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	auto := filepath.Join(dir, "auto")
	os.Mkdir(auto, 0o755)
	link := filepath.Join(dir, "link")
	os.Symlink(filepath.Join(auto, "share"), link)
	plain := filepath.Join(dir, "plain.csv")
	os.WriteFile(plain, []byte("x"), 0o600)
	oldPoints, oldCheck := automountPoints, checkFileFn
	automountPoints = func() []string { return []string{auto} }
	var mu sync.Mutex
	var looked []string
	checkFileFn = func(path string, now time.Time) protocol.FileState {
		mu.Lock()
		looked = append(looked, path)
		mu.Unlock()
		return checkFile(path, now)
	}
	t.Cleanup(func() { automountPoints, checkFileFn = oldPoints, oldCheck })
	refused := []string{"/net/fileserver/share/out.csv", "/net", "/Network/Servers/x", filepath.Join(auto, "share", "x"), filepath.Join(link, "x")}
	if runtime.GOOS == "darwin" {
		refused = append(refused, "/NET/fileserver/x") // case-insensitive filesystem
	}
	var files []protocol.WatchFile
	for _, p := range append(refused, plain) {
		files = append(files, protocol.WatchFile{Path: p})
	}
	got := probeFiles(files, time.Now(), time.Second)
	for i, p := range refused {
		if got[i].Error != errAutomounted {
			t.Errorf("%s: %+v", p, got[i])
		}
	}
	if last := got[len(got)-1]; !last.Exists || last.Error != "" {
		t.Errorf("plain file: %+v", last)
	}
	if len(looked) != 1 || looked[0] != plain {
		t.Fatalf("looked up %v", looked)
	}
}
