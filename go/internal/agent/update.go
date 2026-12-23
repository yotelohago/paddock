//go:build !readonly

package agent

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// updateAgent (SPEC: signed agent update): the admin signed one release
// artifact by URL and SHA-256. The agent checks it can update itself, that
// the version is newer and the artifact is the one for this install, then
// downloads it into a root-only folder, verifies the hash before using it in
// any way, and installs it with the platform's own method. The new agent
// reports its version when it reconnects.

var (
	// updatePrefix: where updates may come from (tests point it at a local server).
	updatePrefix = protocol.UpdateDownloadPrefix()
	// updateRoots: CAs for the download; nil = the system's.
	updateRoots *x509.CertPool
	// maxUpdateBytes caps a download (release files are tens of MB).
	maxUpdateBytes int64 = 256 << 20
	// installedOS: the OS the install methods are chosen for (tests vary it).
	installedOS = runtime.GOOS
	// currentInstall: how this agent is installed (tests replace it).
	currentInstall = agentInstall
	// updateTarget: the binary a macosService or tarball update replaces.
	updateTarget = func(kind string) (string, error) {
		if kind == protocol.InstallMacOSService {
			return macOSServiceBin, nil
		}
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(exe)
	}
)

func (r *runner) updateAgent(ctx context.Context, v verified) cmdResult {
	var seq int64
	say := func(format string, a ...any) {
		r.output(v.CommandID, "stdout", seq, fmt.Sprintf(format, a...)+"\n")
		seq++
	}
	inst := currentInstall()
	if !inst.Updatable {
		return failed("this agent can't update itself: %s", inst.Reason)
	}
	args, err := protocol.ParseUpdateAgentArgs(v.Batch.Args, updatePrefix)
	if err != nil {
		return failed("%v", err)
	}
	switch c, err := protocol.CompareVersions(args.Version, Version); {
	case err != nil:
		return failed("%v", err)
	case c == 0:
		return failed("already running %s", Version)
	case c < 0:
		return failed("refusing to downgrade from %s to %s", Version, args.Version)
	}
	want, _, found := protocol.AgentArtifact(args.Version, osName(installedOS), inst.Kind, inst.ArtifactArch)
	if !found || want != args.Artifact {
		return failed("this agent (%s, %s) updates from %s, not %s", inst.Kind, inst.ArtifactArch, want, args.Artifact)
	}

	dir := updateDir(r.a.Paths)
	os.RemoveAll(dir) // an earlier update's leftovers
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return failed("update folder: %v", err)
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	file := filepath.Join(dir, args.Artifact)
	say("updating the agent from %s to %s", Version, args.Version)
	say("downloading %s", args.URL)
	n, sum, err := download(ctx, args.URL, file, r.a.Config.ProxyFunc())
	if err != nil {
		return failed("download: %v", err)
	}
	if sum != args.SHA256 {
		return failed("SHA-256 mismatch: the download is %s, the signed command expects %s; nothing was installed", sum, args.SHA256)
	}
	say("verified %s (%d bytes, SHA-256 %s)", args.Artifact, n, sum)

	after, err := r.installUpdate(ctx, inst, args, file, dir, say)
	if err != nil {
		return failed("%v", err)
	}
	keep = after.keepDir
	res := ok()
	res.afterSend = after.run
	return res
}

// installStep is what happens after the result is reported: restarting the
// agent, or starting the package installer that restarts it.
type installStep struct {
	run     func()
	keepDir bool // the installer still needs the downloaded file
}

// download fetches url (HTTPS only, redirects to HTTPS only, at most
// maxUpdateBytes) into a new file, returning its size and SHA-256.
func download(ctx context.Context, rawURL, path string, proxy func(*http.Request) (*url.URL, error)) (int64, string, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = proxy
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: updateRoots}
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing a redirect to %s", req.URL.Scheme)
		}
		return nil
	}}
	if u, err := url.Parse(rawURL); err != nil || u.Scheme != "https" {
		return 0, "", errors.New("not an https URL")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "paddock-agent/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxUpdateBytes {
		return 0, "", fmt.Errorf("%d bytes is more than the %d allowed", resp.ContentLength, maxUpdateBytes)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxUpdateBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxUpdateBytes {
		err = fmt.Errorf("more than the %d bytes allowed", maxUpdateBytes)
	}
	if err != nil {
		os.Remove(path)
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// extractBinary copies the archive's top-level "paddock" (or paddock.exe)
// to dst, executable, refusing anything but a regular file.
func extractBinary(archive, dst string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return errors.New("the archive has no paddock binary")
		}
		if err != nil {
			return err
		}
		if strings.TrimPrefix(h.Name, "./") != "paddock" {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > maxUpdateBytes {
			return errors.New("the archive's paddock is not a regular file of a sensible size")
		}
		os.Remove(dst)
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(tr, h.Size))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Chmod(dst, 0o755) // regardless of umask
		}
		if err != nil {
			os.Remove(dst)
		}
		return err
	}
}

// replaceBinary swaps target for the binary in archive: written next to it,
// checked to run and report version, the current one kept as
// paddock.previous, then renamed over target (atomic: target always exists).
func replaceBinary(ctx context.Context, archive, target, version string, say func(string, ...any)) error {
	dir := filepath.Dir(target)
	tmp := filepath.Join(dir, newBinaryName)
	if err := extractBinary(archive, tmp); err != nil {
		return fmt.Errorf("unpack: %v", err)
	}
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := checkBinaryVersion(ctx, tmp, version); err != nil {
		return err
	}
	prev := filepath.Join(dir, "paddock.previous")
	os.Remove(prev)
	if err := os.Link(target, prev); err != nil {
		if err := copyFile(target, prev); err != nil {
			say("note: couldn't keep the previous binary: %v", err)
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("replace %s: %v", target, err)
	}
	ok = true
	say("installed %s (previous binary kept as %s)", target, prev)
	return nil
}

// checkBinaryVersion runs `<bin> version` and expects "paddock <version>".
func checkBinaryVersion(ctx context.Context, bin, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := runBinary(ctx, bin, "version")
	if err != nil {
		return fmt.Errorf("the new binary doesn't run here: %v", err)
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != "paddock" || f[1] != strings.TrimPrefix(version, "v") {
		return fmt.Errorf("the new binary reports %q, not %s", strings.TrimSpace(string(out)), version)
	}
	if strings.Contains(string(out), "read-only") {
		return errors.New("the new binary is a read-only agent")
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// restartAfterReport re-executes the (new) agent once the result is out.
func (r *runner) restartAfterReport() func() {
	return func() {
		time.Sleep(500 * time.Millisecond) // let the result reach the hub
		r.a.Log.Info("restarting into the updated agent")
		r.a.Hooks.Restart()
	}
}

func runBinary(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{}
	return cmd.Output()
}
