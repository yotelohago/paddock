//go:build windows

package agent

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFile renames tmp over path. Windows won't replace a file while
// another handle has it open without FILE_SHARE_DELETE, which is how
// os.ReadFile opens it (`paddock agent status`, a backup or antivirus scan),
// so a read at the wrong moment made the write fail and the state on disk
// fell behind (the hub's addresses stayed the welcome's list). Retried for
// up to a second.
func replaceFile(tmp, path string) error {
	var err error
	for range 100 {
		if err = os.Rename(tmp, path); err == nil ||
			!errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}
