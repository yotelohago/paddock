package platform

import (
	"context"
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// windowsServices lists Win32 services with state and PID in one
// EnumServicesStatusEx call (no per-service queries).
var _ ServiceWatcher = win{}

func windowsServices() (map[string]ServiceStatus, []protocol.ServiceInfo, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseServiceHandle(h)
	states := map[string]ServiceStatus{}
	var list []protocol.ServiceInfo
	var resume uint32
	buf := make([]byte, 64<<10)
	for {
		var needed, count uint32
		err := windows.EnumServicesStatusEx(h, windows.SC_ENUM_PROCESS_INFO,
			windows.SERVICE_WIN32_OWN_PROCESS|windows.SERVICE_WIN32_SHARE_PROCESS, windows.SERVICE_STATE_ALL,
			&buf[0], uint32(len(buf)), &needed, &count, &resume, nil)
		more := errors.Is(err, windows.ERROR_MORE_DATA)
		if err != nil && !more {
			return nil, nil, err
		}
		if count > 0 {
			entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
			for _, e := range entries {
				name := windows.UTF16PtrToString(e.ServiceName)
				st := winServiceState(e.ServiceStatusProcess)
				states[name] = ServiceStatus{State: st, PID: int(e.ServiceStatusProcess.ProcessId)}
				list = append(list, protocol.ServiceInfo{Name: name, DisplayName: windows.UTF16PtrToString(e.DisplayName), State: st})
			}
		}
		if !more {
			break
		}
		if count == 0 {
			if needed <= uint32(len(buf)) {
				break // no progress possible
			}
			buf = make([]byte, needed)
		}
	}
	return states, sortServices(list), nil
}

func winServiceState(s windows.SERVICE_STATUS_PROCESS) string {
	switch s.CurrentState {
	case windows.SERVICE_RUNNING:
		return protocol.ServiceRunning
	case windows.SERVICE_START_PENDING, windows.SERVICE_CONTINUE_PENDING:
		return protocol.ServiceStarting
	case windows.SERVICE_STOP_PENDING, windows.SERVICE_PAUSE_PENDING:
		return protocol.ServiceStopping
	}
	// Stopped (or paused). A non-zero exit code means it failed; 1077 is
	// "never started since boot", not a failure.
	if s.Win32ExitCode != 0 && s.Win32ExitCode != 1077 {
		return protocol.ServiceFailed
	}
	return protocol.ServiceStopped
}

func collectServicesWindows(_ context.Context, inv *protocol.Inventory) error {
	_, list, err := windowsServices()
	if err != nil {
		return err
	}
	inv.Services = list
	return nil
}

func (win) ServiceStates(_ context.Context, names []string) (map[string]ServiceStatus, error) {
	if len(names) == 0 {
		return map[string]ServiceStatus{}, nil
	}
	all, _, err := windowsServices()
	if err != nil {
		return nil, err
	}
	return statesFor(all, names), nil
}

// ProcessCPU is kernel+user time from GetProcessTimes. Services sharing a
// svchost process share its CPU time.
func (win) ProcessCPU(_ context.Context, pid int) (time.Duration, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0, false
	}
	ticks := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(ticks(k)+ticks(u)) * 100, true
}
