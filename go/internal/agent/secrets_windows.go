//go:build !readonly && windows

package agent

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// secureSecretsDir: LocalSystem and Administrators only, not inherited from
// ProgramData; files inside get their own ACL.
func secureSecretsDir(dir string) error { return setDACL(dir, "D:P(A;;FA;;;SY)(A;;FA;;;BA)") }

// secureSecretFile: LocalSystem and Administrators, plus read for owner.
func secureSecretFile(path, owner string) error {
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if owner != "" {
		sid, _, _, err := windows.LookupSID("", owner)
		if err != nil {
			return fmt.Errorf("user %s: %w", owner, err)
		}
		sddl += "(A;;FR;;;" + sid.String() + ")"
	}
	return setDACL(path, sddl)
}

func setDACL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// restartService stops and starts a Windows service if it's running.
func restartService(ctx context.Context, name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Running {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	for st.State != svc.Stopped {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return s.Start()
}
