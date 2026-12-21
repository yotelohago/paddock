//go:build windows

package platform

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var procK32GetProcessMemoryInfo = kernel32.NewProc("K32GetProcessMemoryInfo")

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// Processes reads every process (Toolhelp snapshot, then per-process times,
// memory, path and owner). Windows has no simple run state: every process is
// "running". Protected processes the service can't open keep name and PID only.
func Processes() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	users := map[string]string{}
	var out []Proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		p := Proc{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Threads: int(e.Threads),
			Name: windows.UTF16ToString(e.ExeFile[:]), State: protocol.ProcRunning}
		if p.PID == 0 {
			continue // System Idle Process
		}
		fillWindowsProc(&p, users)
		out = append(out, p)
	}
	return out, nil
}

func fillWindowsProc(p *Proc, users map[string]string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.PID))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		ft := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
		p.CPUTime = time.Duration(ft(kernel)+ft(user)) * 100 // 100 ns units
		p.StartedAt = time.Unix(0, created.Nanoseconds()).Truncate(time.Second)
	}
	var mc processMemoryCounters
	mc.CB = uint32(unsafe.Sizeof(mc))
	if r, _, _ := procK32GetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&mc)), uintptr(mc.CB)); r != 0 {
		p.MemBytes = uint64(mc.WorkingSetSize)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		p.Command = Truncate(windows.UTF16ToString(buf[:n]), protocol.MaxProcessCmdLen)
	}
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
		defer tok.Close()
		if tu, err := tok.GetTokenUser(); err == nil {
			key := tu.User.Sid.String()
			name, ok := users[key]
			if !ok {
				if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
					name = acct
					if dom != "" && dom != "NT AUTHORITY" {
						name = dom + `\` + acct
					}
				}
				users[key] = name
			}
			p.User = name
		}
	}
}

const ProcStateFromCPU = false
