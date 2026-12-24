package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// LookPath finds a tool for running as the agent itself (LookPathAs with
// no user): the file to execute.
func LookPath(name string) (string, error) {
	exe, _, err := LookPathAs("", name)
	return exe, err
}

// ExitError carries a non-zero exit with captured stderr.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit %d: %s", e.Code, strings.TrimSpace(e.Stderr))
}

// Command is argv[0] resolved with LookPathAs for asUser (exe executed,
// argv0 kept as the name it was found by), never through a shell.
func command(ctx context.Context, asUser, name string, args ...string) (*exec.Cmd, error) {
	exe, argv0, err := LookPathAs(asUser, name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Args[0] = argv0
	if err := prepare(cmd, asUser); err != nil {
		return nil, err
	}
	return cmd, nil
}

// Run executes argv (never through a shell) and returns stdout. If asUser is
// non-empty and differs from the current user, the process runs as that user
// (requires root). Timeouts come from ctx.
func Run(ctx context.Context, asUser string, name string, args ...string) ([]byte, error) {
	cmd, err := command(ctx, asUser, name, args...)
	if err != nil {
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
