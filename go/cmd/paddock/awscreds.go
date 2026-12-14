package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// awsCredentials is `paddock aws credentials --profile P`: the AWS CLI's
// credential_process for profiles the Paddock app manages. It asks the app
// (over a socket only this user can open) and prints the credentials in the
// credential_process format. The app keeps SSO sessions in the Keychain,
// renews them, and opens the browser when a new sign-in is needed, so this
// may wait for that.
func awsCredentials(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aws credentials", flag.ContinueOnError)
	profile := fs.String("profile", "", "the Paddock profile name")
	sock := fs.String("socket", defaultAWSSocket(), "the Paddock app's socket")
	wait := fs.Duration("timeout", 5*time.Minute, "how long to wait (a browser sign-in may be needed)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !awsProfileRe.MatchString(*profile) {
		return errors.New("--profile: letters, digits and . _ - (up to 64)")
	}
	if *sock == "" {
		return errors.New("the Paddock app's AWS credentials need macOS")
	}
	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	out, err := askApp(ctx, *sock, *profile, openPaddockApp)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

var awsProfileRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func defaultAWSSocket() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Library", "Application Support", "Paddock", "aws.sock")
}

// processCreds is the credential_process output (Version 1).
type processCreds struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken,omitempty"`
	Expiration      string `json:"Expiration,omitempty"`
}

// askApp sends {"profile":…} and returns the checked credential JSON. When
// the app isn't running, start() launches it once and the dial is retried.
func askApp(ctx context.Context, sock, profile string, start func() bool) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil && start != nil && start() {
		for i := 0; i < 40 && err != nil && ctx.Err() == nil; i++ {
			time.Sleep(250 * time.Millisecond)
			conn, err = d.DialContext(ctx, "unix", sock)
		}
	}
	if err != nil {
		return nil, errors.New("the Paddock app isn't running: open it (it manages this profile's AWS sign-in)")
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	req, _ := json.Marshal(map[string]string{"profile": profile})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 64<<10)).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, errors.New("timed out waiting for Paddock (sign-in not finished?)")
		}
		return nil, fmt.Errorf("no answer from Paddock: %w", err)
	}
	var resp struct {
		processCreds
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, errors.New("Paddock sent an answer this version doesn't understand")
	}
	if resp.Error != "" {
		return nil, errors.New("Paddock: " + resp.Error)
	}
	c := resp.processCreds
	if c.Version != 1 || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("Paddock sent incomplete credentials")
	}
	return json.Marshal(c)
}

// openPaddockApp launches the app this binary is bundled in (…/X.app/
// Contents/MacOS/paddock), in the background. False when not in an app.
func openPaddockApp() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if !strings.HasSuffix(app, ".app") || filepath.Base(filepath.Dir(exe)) != "MacOS" {
		return false
	}
	return exec.Command("/usr/bin/open", "-g", "-a", app).Run() == nil
}
