//go:build darwin

package platform

/*
#include "procs_darwin.h"
*/
import "C"

import (
	"errors"
	"os/user"
	"strconv"
	"time"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

const maxDarwinProcs = 8192

// Processes reads every process through libproc (the agent runs as root, so
// it sees every process; as another user it sees fewer, with no arguments).
func Processes() ([]Proc, error) {
	buf := make([]C.paddock_proc, maxDarwinProcs)
	n := int(C.paddock_procs((*C.paddock_proc)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n < 0 {
		return nil, errors.New("process list unavailable")
	}
	names := map[int]string{}
	args := make([]byte, protocol.MaxProcessCmdLen+1)
	out := make([]Proc, 0, n)
	for _, c := range buf[:n] {
		p := Proc{PID: int(c.pid), PPID: int(c.ppid), Name: C.GoString(&c.name[0]), CPUTime: time.Duration(c.cpu_ns),
			MemBytes: uint64(c.rss), Threads: int(c.threads), State: darwinState(int(c.status))}
		if c.start_sec > 0 {
			p.StartedAt = time.Unix(int64(c.start_sec), 0)
		}
		uid := int(c.uid)
		name, ok := names[uid]
		if !ok {
			name = strconv.Itoa(uid)
			if u, err := user.LookupId(name); err == nil {
				name = u.Username
			}
			names[uid] = name
		}
		p.User = name
		if w := int(C.paddock_proc_args(c.pid, (*C.char)(unsafe.Pointer(&args[0])), C.int(len(args)))); w > 0 {
			p.Command = Cmdline(args[:w], protocol.MaxProcessCmdLen)
		}
		out = append(out, p)
	}
	return out, nil
}

// darwinState: macOS reports most processes as SRUN whether or not they
// run; "sleeping" here, and the agent marks the ones that used CPU as running.
func darwinState(status int) string {
	switch status {
	case 4: // SSTOP
		return protocol.ProcStopped
	case 5: // SZOMB
		return protocol.ProcZombie
	case 1: // SIDL
		return protocol.ProcIdle
	}
	return protocol.ProcSleeping
}

// ProcStateFromCPU: the OS reports no reliable run state; the agent marks
// processes that used CPU since its previous list as running.
const ProcStateFromCPU = true
