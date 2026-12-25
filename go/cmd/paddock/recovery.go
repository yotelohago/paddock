package main

// Recovery when no approved admin Mac is left (lost, replaced, or its key
// became unusable). Both commands need local administrator access to the
// machine they run on, which already means full control of it: they never
// let the hub, or anyone remote, choose which keys are trusted.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

func splitIDs(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(k), " ", "")); k != "" {
			out = append(out, k)
		}
	}
	return out
}

func confirm(prompt string) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("pass --yes to run without a terminal")
	}
	fmt.Print(prompt + " [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return errors.New("cancelled")
	}
	return nil
}

// paddock hub admins [reset --approve ID[,ID] [--yes]]
func hubAdmins(ctx context.Context, args []string) error {
	st, err := store.OpenSQLite(ctx, hubDBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	if len(args) == 0 || args[0] == "list" {
		keys, err := st.ListAdminKeys(ctx)
		if err != nil {
			return err
		}
		for _, k := range keys {
			state := "pending"
			switch {
			case k.RevokedAt != nil:
				state = "removed"
			case k.Approved:
				state = "approved"
			}
			fmt.Printf("%s  %-8s  %s  (paired %s)\n", k.KeyID, state, k.DeviceName, k.CreatedAt.Local().Format("2006-01-02 15:04"))
		}
		return nil
	}
	if args[0] != "reset" {
		return errors.New("usage: paddock hub admins [list] | reset --approve KEYID[,KEYID] [--yes]")
	}
	fs := flag.NewFlagSet("hub admins reset", flag.ContinueOnError)
	approve := fs.String("approve", "", "admin key ids to keep (paired admin Macs, e.g. a Mac that just paired again)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	keep := splitIDs(*approve)
	if len(keep) == 0 {
		return errors.New("--approve is required (see `paddock hub admins` for the paired keys)")
	}
	if !*yes {
		if err := confirm(fmt.Sprintf("Make %s the only approved admin Mac(s) and remove every other one?", strings.Join(keep, ", "))); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if err := st.ResetAdminKeys(ctx, keep, now); errors.Is(err, store.ErrNotFound) {
		return errors.New("a key isn't paired with this hub: pair the Mac first (it shows as pending in `paddock hub admins`)")
	} else if err != nil {
		return err
	}
	summary := "recovery: approved " + strings.Join(keep, ", ") + " and removed every other admin Mac"
	st.AddAudit(ctx, store.Audit{At: now, Actor: "hub owner (paddock hub admins reset)", Action: "admin.reset", Targets: keep, Summary: &summary})
	fmt.Printf(`Done. The hub now accepts commands signed by: %s
Restart the hub if it is running. Machines still trust the old keys: on each
one, as administrator/root, run
  paddock agent trust reset --admin-keys %s
and restart its agent.
`, strings.Join(keep, ", "), strings.Join(keep, ","))
	return nil
}

// paddock agent trust reset --admin-keys ID[,ID] [--dir D] [--yes]
func agentTrust(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "reset" {
		return errors.New("usage: paddock agent trust reset --admin-keys KEYID[,KEYID] [--dir D] [--yes]")
	}
	var keys string
	var yes bool
	paths, err := agentFlags("trust reset", args[1:], func(fs *flag.FlagSet) {
		fs.StringVar(&keys, "admin-keys", "", "admin key ids to trust from now on (only these)")
		fs.BoolVar(&yes, "yes", false, "don't ask for confirmation")
	})
	if err != nil {
		return err
	}
	ids := splitIDs(keys)
	if len(ids) == 0 {
		return errors.New("--admin-keys is required")
	}
	cfg, err := agent.LoadConfig(paths.ConfigFile)
	if err != nil {
		return err
	}
	creds, err := agent.LoadCredentials(paths)
	if err != nil {
		return fmt.Errorf("not enrolled (or not run as administrator/root): %w", err)
	}
	trust, err := agent.LoadTrust(paths)
	if err != nil {
		return err
	}
	// The public keys come from the agent's own hub over the pinned TLS key
	// (at the address that last connected, the enrolled one if none); only
	// the ids typed here are kept.
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(agent.PreferredHubURL(paths, cfg), "/")+"/agent/v1/admin-keys", nil)
	req.Header.Set("Authorization", "Bearer "+creds.AgentToken)
	client, err := tlspin.Client(cfg.HubCertFingerprint, cfg.HubCA, 20*time.Second)
	if err != nil {
		return err
	}
	cfg.UseProxy(client)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("reach the hub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hub answered %s (is the hub updated?)", resp.Status)
	}
	var offered protocol.AgentAdminKeys
	if err := json.NewDecoder(resp.Body).Decode(&offered); err != nil {
		return err
	}
	if trust.HubID != "" && offered.HubID != trust.HubID {
		return fmt.Errorf("the hub's id is %s but this machine belongs to %s: refusing", offered.HubID, trust.HubID)
	}
	// Roles only from a signed key set these keys verify; until one, they
	// have no rights (see agent.PinTrust). The key-set version is kept: the
	// next signed key set must still be newer.
	next, err := agent.PinTrust(offered.HubID, offered.AdminKeys, ids, offered.KeySet, trust.KeySetVersion)
	if err != nil {
		return err
	}
	if !yes {
		fmt.Printf("Currently trusted: %s\n", strings.Join(keyIDList(trust.AdminKeys), ", "))
		if err := confirm(fmt.Sprintf("Trust only %s from now on?", strings.Join(ids, ", "))); err != nil {
			return err
		}
	}
	if err := agent.SaveTrust(paths, next); err != nil {
		return err
	}
	fmt.Println("Saved. Restart the agent to apply (it keeps the trusted keys in memory).")
	if agent.RolesUnverified(next.AdminKeys) {
		fmt.Println("These keys can run nothing until one of them signs the next admin key set (approve or change a device in the app): their roles come only from a signed set.")
	}
	return nil
}

func keyIDList(ks []protocol.AdminKey) []string {
	out := make([]string, len(ks))
	for i, k := range ks {
		out[i] = k.KeyID
	}
	return out
}
