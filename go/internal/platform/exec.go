package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// LookPath finds a tool on PATH or in common install locations.
func LookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range extraPath {
		p := filepath.Join(dir, name+exeSuffix)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && executable(st) {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found", name)
}

// ExitError carries a non-zero exit with captured stderr.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit %d: %s", e.Code, strings.TrimSpace(e.Stderr))
}

// Run executes argv (never through a shell) and returns stdout. If asUser is
// non-empty and differs from the current user, the process runs as that user
// (requires root). Timeouts come from ctx.
func Run(ctx context.Context, asUser string, name string, args ...string) ([]byte, error) {
	path, err := LookPath(name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if err := prepare(cmd, asUser); err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		return stdout.Bytes(), ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return stdout.Bytes(), &ExitError{Code: ee.ExitCode(), Stderr: stderr.String()}
	}
	return stdout.Bytes(), err
}
