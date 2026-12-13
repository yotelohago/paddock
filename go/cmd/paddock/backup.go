package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/hub/settings"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

func hubDBPath() string {
	if p := config.Getenv("PADDOCK_DB_PATH"); p != "" {
		return config.ExpandHome(p)
	}
	return "paddock.db"
}

// passphrase comes from PADDOCK_BACKUP_PASSPHRASE, else is typed (not echoed).
func passphrase(confirm bool) (string, error) {
	if p := config.Getenv("PADDOCK_BACKUP_PASSPHRASE"); p != "" {
		return p, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("set PADDOCK_BACKUP_PASSPHRASE or run in a terminal to type the passphrase")
	}
	read := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	p, err := read("Backup passphrase: ")
	if err != nil {
		return "", err
	}
	if confirm {
		if len(p) < backup.MinPassphrase {
			return "", backup.ErrShort
		}
		again, err := read("Repeat passphrase: ")
		if err != nil {
			return "", err
		}
		if again != p {
			return "", errors.New("the passphrases don't match")
		}
	}
	return p, nil
}

func hubBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hub backup", flag.ContinueOnError)
	out := fs.String("out", "", "file to write (default: paddock-hub-DATE.paddockbackup in the current directory)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dbPath := hubDBPath()
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("no hub database at %s (set PADDOCK_DB_PATH): %w", dbPath, err)
	}
	dir := filepath.Dir(dbPath)
	now := time.Now().UTC()
	if *out == "" {
		*out = "paddock-hub-" + now.Format("2006-01-02") + ".paddockbackup"
	}
	pass, err := passphrase(true)
	if err != nil {
		return err
	}
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ms, err := st.ListMachines(ctx)
	if err != nil {
		return err
	}
	hubID, err := settings.HubID(dir)
	if err != nil {
		return err
	}
	fp := ""
	if _, err := os.Stat(filepath.Join(dir, "hub-tls.key")); err == nil {
		if fp, err = hubKeyFingerprint(filepath.Join(dir, "paddock.db")); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = backup.Write(f, backup.Source{DataDir: dir, Snapshot: func(dest string) error { return st.Snapshot(ctx, dest) },
		Header: backup.Header{CreatedAt: now, HubID: hubID, Fingerprint: fp, Machines: len(ms)}}, pass)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	fmt.Printf("Wrote %s (%d machines, hub %s).\nKeep the passphrase safe: without it the backup can't be restored.\n", *out, len(ms), hubID)
	return nil
}

func hubRestore(args []string) error {
	fs := flag.NewFlagSet("hub restore", flag.ContinueOnError)
	force := fs.Bool("force", false, "replace an existing hub in the data directory (its files are moved to pre-restore-<time>/, not deleted)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: paddock hub restore [--force] [--yes] FILE   (stop the hub first; restores into the directory of PADDOCK_DB_PATH)")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	h, err := backup.ReadHeader(f)
	if err != nil {
		return err
	}
	dir := filepath.Dir(hubDBPath())
	fmt.Printf("Backup of hub %s from %s: %d machines, key fingerprint %s\nRestore into: %s\n",
		h.HubID, h.CreatedAt.Local().Format("2006-01-02 15:04"), h.Machines, tlspin.Grouped(h.Fingerprint), dir)
	if !*yes {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("pass --yes to restore without a terminal")
		}
		fmt.Print("Make sure the hub is stopped. Continue? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("cancelled")
		}
	}
	pass, err := passphrase(false)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	if _, err := backup.Restore(f, pass, dir, *force, time.Now()); err != nil {
		if errors.Is(err, backup.ErrDestination) {
			return fmt.Errorf("%w: %s (use --force to replace it; the current files are kept in pre-restore-<time>/)", err, dir)
		}
		return err
	}
	fmt.Println("Restored. Start the hub; agents reconnect once they can reach this machine at the URL they were enrolled with.")
	return nil
}
