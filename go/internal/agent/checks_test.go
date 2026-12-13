package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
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
