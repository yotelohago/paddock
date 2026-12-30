package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Per-feature access (SPEC §34.4). A key's access is a list of grants, each
// a set of permissions plus a scope (machines: all, signed groups or listed
// agent ids; logins for SSH; vault folders). Roles are presets of grants:
// a key with only a role has exactly its preset, and behaves as before
// access existed. Access lives in the signed key set (paddock.keyset.v1,
// per key `access`, and the set's `groups`), so as with roles the hub can
// never grant power: agents enforce commands against the set they trust,
// the hub derives its scopes and machine filter from the latest verified
// set, and clients verify vault writes against it.
//
// `role` stays on every key and must be a preset fully contained in the
// key's access (rule roleExceedsAccess), so verifiers too old for access
// apply the role and give a customised key less, never more. Unknown
// permission names are ignored (grants only add); unknown roles are still
// refused.
//
// This file is the single Go copy of the permission list, the presets and
// the command → permission table. apple/Sources/PaddockProtocol/Access.swift
// mirrors it; both are checked against protocol/fixtures/roles/rights.json,
// access-eval.json and access-keysets.json.

// Permissions.
const (
	PermFleetView         = "fleet.view"          // machines, inventory, live views, processes, containers, software
	PermHistoryView       = "history.view"        // status, metrics, traffic, command history and output, load tests
	PermActivityView      = "activity.view"       // audit log, LLM proposals
	PermFleetOperate      = "fleet.operate"       // reject proposals, start load tests
	PermAlarmsView        = "alarms.view"         // alarms, rules (read), notifications
	PermAlarmsHandle      = "alarms.handle"       // acknowledge, snooze
	PermCmdRefresh        = "cmd.refresh"         // refreshInventory
	PermCmdUpdatesCheck   = "cmd.updates.check"   // checkUpdates
	PermCmdUpdatesInstall = "cmd.updates.install" // installUpdates
	PermCmdSession        = "cmd.session"         // lockScreen, noSleep, powerSettings, wakeOnLan
	PermCmdPower          = "cmd.power"           // reboot, shutdown
	PermCmdServicesStart  = "cmd.services.start"  // container start…, limaCtl start/restart
	PermCmdServicesStop   = "cmd.services.stop"   // container stop…, limaCtl stop
	PermCmdProcessesKill  = "cmd.processes.kill"  // killProcess
	PermCmdAgent          = "cmd.agent"           // setConfig, resetConfig, updateAgent
	PermCmdSecrets        = "cmd.secrets"         // machine-secret bundles (SPEC §26), with vault.read
	PermCmdShell          = "cmd.shell"           // shell, container run, installSSHKey, any kind an agent doesn't know
	PermSSHTerminal       = "ssh.terminal"
	PermSSHFilesRead      = "ssh.files.read"
	PermSSHFilesWrite     = "ssh.files.write"
	PermSSHForward        = "ssh.forward"
	PermSSHForwardRemote  = "ssh.forward.remote"
	PermSSHBrowse         = "ssh.browse"
	PermSSHDesktop        = "ssh.desktop"
	PermVaultRead         = "vault.read"
	PermVaultWrite        = "vault.write"
	PermHubSettings       = "hub.settings"
	PermHubMachines       = "hub.machines"
	PermTokensMCP         = "tokens.mcp"
	PermTokensNotify      = "tokens.notify"
	PermAccessManage      = "access.manage" // owners only: tied to role owner, so older verifiers agree
)

// What a permission is scoped by (Permission.Scope; none: hub-wide).
const (
	ScopeByMachines = "machines"
	ScopeByLogins   = "logins"
	ScopeByFolders  = "folders"
)

// Where a permission is enforced (Permission.EnforcedBy). "app" means
// nothing stops a modified app (the SSH tools until Paddock manages sshd).
const (
	EnforcedByHub        = "hub"
	EnforcedByAgent      = "agent"
	EnforcedByApp        = "app"
	EnforcedByVault      = "vault"
	EnforcedBySignatures = "signatures"
)

// Permission describes one permission: the Access tab's section it sits
// in, what scopes it, where it is enforced, and (commands) the class
// bundle it belongs to in the picker.
type Permission struct {
	Name       string   `json:"name"`
	Section    string   `json:"section"`
	Scope      []string `json:"scope"`
	EnforcedBy string   `json:"enforcedBy"`
	Class      string   `json:"class,omitempty"`
}

var (
	byMachines       = []string{ScopeByMachines}
	byMachinesLogins = []string{ScopeByMachines, ScopeByLogins}
	byFolders        = []string{ScopeByFolders}
	hubWide          = []string{}
)

// Permissions lists every permission, in the Access tab's order.
var Permissions = []Permission{
	{PermFleetView, "fleet", byMachines, EnforcedByHub, ""},
	{PermHistoryView, "fleet", byMachines, EnforcedByHub, ""},
	{PermActivityView, "fleet", byMachines, EnforcedByHub, ""},
	{PermFleetOperate, "fleet", byMachines, EnforcedByHub, ""},
	{PermAlarmsView, "alarms", byMachines, EnforcedByHub, ""},
	{PermAlarmsHandle, "alarms", byMachines, EnforcedByHub, ""},
	{PermCmdRefresh, "commands", byMachines, EnforcedByAgent, ClassRead},
	{PermCmdUpdatesCheck, "commands", byMachines, EnforcedByAgent, ClassActions},
	{PermCmdUpdatesInstall, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdSession, "commands", byMachines, EnforcedByAgent, ClassActions},
	{PermCmdPower, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdServicesStart, "commands", byMachines, EnforcedByAgent, ClassActions},
	{PermCmdServicesStop, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdProcessesKill, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdAgent, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdSecrets, "commands", byMachines, EnforcedByAgent, ClassDestructive},
	{PermCmdShell, "commands", byMachines, EnforcedByAgent, ClassShell},
	{PermSSHTerminal, "terminal", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHFilesRead, "files", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHFilesWrite, "files", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHForward, "forwarding", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHForwardRemote, "forwarding", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHBrowse, "browse", byMachinesLogins, EnforcedByApp, ""},
	{PermSSHDesktop, "desktop", byMachinesLogins, EnforcedByApp, ""},
	{PermVaultRead, "vault", byFolders, EnforcedByVault, ""},
	{PermVaultWrite, "vault", byFolders, EnforcedBySignatures, ""},
	{PermHubSettings, "hub", hubWide, EnforcedByHub, ""},
	{PermHubMachines, "hub", hubWide, EnforcedByHub, ""},
	{PermTokensMCP, "tokens", hubWide, EnforcedByHub, ""},
	{PermTokensNotify, "tokens", hubWide, EnforcedByHub, ""},
	{PermAccessManage, "access", hubWide, EnforcedBySignatures, ""},
}

var permIndex = func() map[string]Permission {
	m := map[string]Permission{}
	for _, p := range Permissions {
		m[p.Name] = p
	}
	return m
}()

// PermissionNamed: a permission this version knows (false: from a newer app; ignored).
func PermissionNamed(name string) (Permission, bool) { p, ok := permIndex[name]; return p, ok }

func (p Permission) scopedBy(s string) bool { return slices.Contains(p.Scope, s) }

// hubScopeOf: the hub scope a permission gives a device's token. Commands
// and SSH have none (agents and sshd enforce them). Several permissions
// share a scope: the hub's scopes stay those of roles.go.
var hubScopeOf = map[string]string{
	PermFleetView:    ScopeFleet,
	PermHistoryView:  ScopeHistory,
	PermActivityView: ScopeActivity,
	PermFleetOperate: ScopeOperate,
	PermAlarmsView:   ScopeAlarms,
	PermAlarmsHandle: ScopeOperate,
	PermVaultRead:    ScopeVaultBlob,
	PermVaultWrite:   ScopeVaultWrite,
	PermHubSettings:  ScopeManageHub,
	PermHubMachines:  ScopeManageHub,
	PermTokensMCP:    ScopeManageHub,
	PermTokensNotify: ScopeManageHub,
	PermAccessManage: ScopeManageAccess,
}

// HubScopeOf is the hub scope a permission gives ("": none).
func HubScopeOf(perm string) string { return hubScopeOf[perm] }

// ---- grants ----

// AccessGrant is one grant: permissions plus their scope. Logins limit only
// the ssh.* permissions and folders only vault.*; absent means not limited
// (a present list names at least one). Logins and folders are carried and
// checked for shape now; agents enforce logins with managed SSH and the
// vault folders with folder keys (later phases).
type AccessGrant struct {
	Allow    []string     `json:"allow"`
	Machines MachineScope `json:"machines"`
	Logins   []string     `json:"logins,omitempty"`
	Folders  []string     `json:"folders,omitempty"`
}

// MachineScope is a grant's machines: "all" (every machine, new ones too),
// or {"groups": [group id…], "ids": [agent id…]}. Hub tags are never a
// scope: groups are signed lists of agent ids.
type MachineScope struct {
	All    bool
	Groups []string
	IDs    []string
}

// AllMachines is the scope "all".
var AllMachines = MachineScope{All: true}

// AccessGroup is a signed, named list of machines (agent ids). A new
// machine joins no group until an owner adds it.
type AccessGroup struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Machines []string `json:"machines"`
}

// The access fields are read with their keys exactly as named (Go matches
// struct fields case-insensitively; Swift and Kotlin don't), so every
// verifier reads the same grants out of the same signed bytes.

func (g *AccessGrant) UnmarshalJSON(b []byte) error {
	m, err := exactObject(b, "grant")
	if err != nil {
		return err
	}
	var out AccessGrant
	if out.Allow, err = stringList(m, "allow", true); err != nil {
		return err
	}
	raw, ok := m["machines"]
	if !ok {
		return errors.New("grant: machines is required")
	}
	if err := json.Unmarshal(raw, &out.Machines); err != nil {
		return err
	}
	if out.Logins, err = stringList(m, "logins", false); err != nil {
		return err
	}
	if out.Folders, err = stringList(m, "folders", false); err != nil {
		return err
	}
	*g = out
	return nil
}

func (m MachineScope) MarshalJSON() ([]byte, error) {
	if m.All {
		return []byte(`"all"`), nil
	}
	return json.Marshal(struct {
		Groups []string `json:"groups,omitempty"`
		IDs    []string `json:"ids,omitempty"`
	}{m.Groups, m.IDs})
}

func (m *MachineScope) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s != "all" {
			return fmt.Errorf("machines: %q (want \"all\" or an object)", s)
		}
		*m = AllMachines
		return nil
	}
	obj, err := exactObject(b, "machines")
	if err != nil {
		return err
	}
	var out MachineScope
	if out.Groups, err = stringList(obj, "groups", false); err != nil {
		return err
	}
	if out.IDs, err = stringList(obj, "ids", false); err != nil {
		return err
	}
	*m = out
	return nil
}

func (g *AccessGroup) UnmarshalJSON(b []byte) error {
	m, err := exactObject(b, "group")
	if err != nil {
		return err
	}
	var out AccessGroup
	for _, f := range []struct {
		key string
		to  *string
	}{{"id", &out.ID}, {"name", &out.Name}} {
		raw, ok := m[f.key]
		if !ok || string(bytes.TrimSpace(raw)) == "null" {
			return fmt.Errorf("group: %s is required", f.key)
		}
		if err := json.Unmarshal(raw, f.to); err != nil {
			return fmt.Errorf("group %s: %w", f.key, err)
		}
	}
	if out.Machines, err = stringList(m, "machines", true); err != nil {
		return err
	}
	*g = out
	return nil
}

// exactObject decodes a JSON object into its members (null is not one).
func exactObject(b []byte, what string) (map[string]json.RawMessage, error) {
	if string(bytes.TrimSpace(b)) == "null" {
		return nil, fmt.Errorf("%s: null", what)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return m, nil
}

// stringList reads member key as a list of strings. Absent (or null) is
// nil, an error when required.
func stringList(m map[string]json.RawMessage, key string, required bool) ([]string, error) {
	raw, ok := m[key]
	if !ok || string(bytes.TrimSpace(raw)) == "null" {
		if required {
			return nil, fmt.Errorf("%s is required", key)
		}
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

// ---- presets ----

func permsOf(names ...[]string) []string { return slices.Concat(names...) }

var (
	presetViewer = []string{PermFleetView, PermHistoryView, PermActivityView, PermAlarmsView, PermCmdRefresh}
	presetOps    = []string{PermAlarmsHandle, PermFleetOperate, PermCmdUpdatesCheck, PermCmdSession, PermCmdServicesStart}
	presetAdmin  = []string{PermCmdUpdatesInstall, PermCmdPower, PermCmdServicesStop, PermCmdProcessesKill, PermCmdAgent, PermCmdSecrets, PermCmdShell}
	presetSSH    = []string{PermSSHTerminal, PermSSHFilesRead, PermSSHFilesWrite, PermSSHForward, PermSSHForwardRemote, PermSSHBrowse, PermSSHDesktop}
	presetHub    = []string{PermHubSettings, PermHubMachines, PermTokensMCP, PermTokensNotify}
)

// presets: each role as grants (all on every machine, logins and folders
// not limited). They reproduce the role table of roles.go exactly; the
// fixture test checks that. None's preset is empty: no grant at all, so it
// is contained in every access and a key with role none has exactly its
// access.
var presets = map[string][]string{
	RoleOwner:       inOrder(permsOf(presetViewer, presetOps, presetAdmin, presetSSH, []string{PermVaultRead, PermVaultWrite}, presetHub, []string{PermAccessManage})),
	RoleAdmin:       inOrder(permsOf(presetViewer, presetOps, presetAdmin, presetSSH, []string{PermVaultRead, PermVaultWrite}, presetHub)),
	RoleOperator:    inOrder(permsOf(presetViewer, presetOps, presetSSH, []string{PermVaultRead})),
	RoleViewer:      inOrder(presetViewer),
	RoleVaultReader: inOrder(permsOf(presetSSH, []string{PermVaultRead})),
	RoleNone:        {},
}

// inOrder sorts permission names into Permissions' order.
func inOrder(names []string) []string {
	out := []string{}
	for _, p := range Permissions {
		if slices.Contains(names, p.Name) {
			out = append(out, p.Name)
		}
	}
	return out
}

// Preset is a role's grants ("" is owner; nil for a role this version
// doesn't know; none: no grant, an empty list).
func Preset(role string) []AccessGrant {
	perms, ok := presets[EffectiveRole(role)]
	if !ok {
		return nil
	}
	if len(perms) == 0 {
		return []AccessGrant{}
	}
	return []AccessGrant{{Allow: slices.Clone(perms), Machines: AllMachines}}
}

// ---- commands → permissions ----

// CommandPermission is the permission a command needs, by kind and args
// (container and limaCtl by action, read once by CommandAction). Anything
// this version doesn't know, or args it can't read unambiguously, needs
// cmd.shell.
func CommandPermission(kind string, args json.RawMessage) string {
	switch kind {
	case KindRefreshInventory:
		return PermCmdRefresh
	case KindCheckUpdates:
		return PermCmdUpdatesCheck
	case KindInstallUpdates:
		return PermCmdUpdatesInstall
	case KindLockScreen, KindNoSleep, KindPowerSettings, KindWakeOnLan:
		return PermCmdSession
	case KindReboot, KindShutdown:
		return PermCmdPower
	case KindKillProcess:
		return PermCmdProcessesKill
	case KindSetConfig, KindResetConfig, KindUpdateAgent:
		return PermCmdAgent
	case KindShell, KindInstallSSHKey:
		return PermCmdShell
	case KindLimaCtl, KindContainer:
		action, ok := CommandAction(args)
		if !ok {
			return PermCmdShell
		}
		if p, ok := actionPermission[kind][action]; ok {
			return p
		}
	}
	return PermCmdShell
}

var actionPermission = map[string]map[string]string{
	KindLimaCtl: {"start": PermCmdServicesStart, "restart": PermCmdServicesStart, "stop": PermCmdServicesStop},
	KindContainer: {
		ContainerStart: PermCmdServicesStart, ContainerRestart: PermCmdServicesStart, ContainerImagePull: PermCmdServicesStart,
		ContainerComposeUp: PermCmdServicesStart, ContainerComposeRestart: PermCmdServicesStart, ContainerComposePull: PermCmdServicesStart,
		ContainerStop: PermCmdServicesStop, ContainerKill: PermCmdServicesStop, ContainerRemove: PermCmdServicesStop,
		ContainerImageRemove: PermCmdServicesStop, ContainerComposeDown: PermCmdServicesStop,
		ContainerRun: PermCmdShell,
	},
}

// SecretDeliveryPermission is what a signed machine-secret bundle needs on
// the machine; the signer also needs vault.read.
const SecretDeliveryPermission = PermCmdSecrets

// CapabilityAccess is the agentInstall capability of agents that enforce
// access (apps show "agent too old for per-feature access" without it:
// such agents apply the role, the key's floor). Agents that report it also
// know the role none.
const CapabilityAccess = "access"

// EnforcesAccess: an agent reporting these agentInstall capabilities
// enforces per-feature access and knows the role none. An agent that never
// reported them (nil: no inventory yet, or older than agentInstall) doesn't,
// so a check that needs it fails closed.
func EnforcesAccess(capabilities []string) bool {
	return slices.Contains(capabilities, CapabilityAccess)
}

// GivesNone: the keys (ids, in next's order) that next gives the role none
// and current doesn't: added with it, or changed to it. Agents too old for
// access refuse a set with a role they don't know, so the hub and the apps
// refuse such a set while any enrolled agent doesn't enforce access (SPEC
// §34.4); a set that keeps a key's none as it was, or takes it away, gives
// nothing new and is never refused for it.
func GivesNone(current, next []AdminKey) []string {
	cur := map[string]string{}
	for _, k := range current {
		cur[k.KeyID] = EffectiveRole(k.Role)
	}
	out := []string{}
	for _, k := range next {
		if EffectiveRole(k.Role) != RoleNone {
			continue
		}
		if r, ok := cur[k.KeyID]; !ok || r != RoleNone {
			out = append(out, k.KeyID)
		}
	}
	return out
}

// ---- evaluation ----

// MachineSet is the machines a permission or hub scope reaches.
type MachineSet struct {
	All bool
	IDs map[string]bool
}

// Has: the set contains machine id.
func (m MachineSet) Has(id string) bool { return m.All || m.IDs[id] }

// Empty: no machine at all.
func (m MachineSet) Empty() bool { return !m.All && len(m.IDs) == 0 }

// KeyAccess is what one key may do: its role and, when customised, its
// grants, with the groups of the set they come from.
type KeyAccess struct {
	Role   string
	Access []AccessGrant // nil: the role's preset
	Groups []AccessGroup
}

// AccessOf finds a key in a set (false: not in it).
func AccessOf(keys []AdminKey, groups []AccessGroup, keyID string) (KeyAccess, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return KeyAccess{Role: k.Role, Access: k.Access, Groups: groups}, true
		}
	}
	return KeyAccess{}, false
}

// Customised: the key has access beyond its role's preset.
func (k KeyAccess) Customised() bool { return k.Access != nil }

// Grants: the key's access, or its role's preset.
func (k KeyAccess) Grants() []AccessGrant {
	if k.Access != nil {
		return k.Access
	}
	return Preset(k.Role)
}

// ManageAccess: the key may sign any key set. Tied to role owner, so
// verifiers too old for access agree.
func (k KeyAccess) ManageAccess() bool { return RightsOf(k.Role).ManageAccess }

func (k KeyAccess) covers(s MachineScope, machineID string) bool {
	if s.All {
		return true
	}
	if machineID == "" {
		return false
	}
	if slices.Contains(s.IDs, machineID) {
		return true
	}
	for _, g := range k.Groups {
		if slices.Contains(s.Groups, g.ID) && slices.Contains(g.Machines, machineID) {
			return true
		}
	}
	return false
}

// granted: a known permission in a grant counts (access.manage only with
// role owner).
func (k KeyAccess) granted(g AccessGrant, perm string) bool {
	if _, ok := permIndex[perm]; !ok || !slices.Contains(g.Allow, perm) {
		return false
	}
	return perm != PermAccessManage || k.ManageAccess()
}

// Allows: may the key use perm on machine machineID? Permissions without a
// machine scope ignore machineID; machine-scoped ones need it. Logins and
// folders are not looked at yet (see AccessGrant). reason is "" when
// allowed, else "role" (a key without access: its role doesn't have it) or
// "access".
func (k KeyAccess) Allows(perm, machineID string) (bool, string) {
	if k.Access == nil {
		if !slices.Contains(presets[EffectiveRole(k.Role)], perm) {
			return false, RejectRole
		}
		return true, ""
	}
	p, ok := permIndex[perm]
	if !ok {
		return false, RejectAccess
	}
	for _, g := range k.Access {
		if k.granted(g, perm) && (!p.scopedBy(ScopeByMachines) || k.covers(g.Machines, machineID)) {
			return true, ""
		}
	}
	return false, RejectAccess
}

// AllowsCommand: may the key run this command on machine machineID? A key
// without access is checked exactly as before access existed (its role's
// command classes, reason "role"); one with access by the kind's
// permission on this machine (reason "access").
func (k KeyAccess) AllowsCommand(kind string, args json.RawMessage, machineID string) (bool, string) {
	if k.Access == nil {
		if !RightsOf(k.Role).AllowsCommand(CommandClass(kind, args)) {
			return false, RejectRole
		}
		return true, ""
	}
	return k.Allows(CommandPermission(kind, args), machineID)
}

// AllowsSecretDelivery: may the key place, rotate or remove machine
// secrets on machine machineID (cmd.secrets there, and vault.read)?
func (k KeyAccess) AllowsSecretDelivery(machineID string) (bool, string) {
	if k.Access == nil {
		if !RightsOf(k.Role).AllowsSecretDelivery() {
			return false, RejectRole
		}
		return true, ""
	}
	if ok, why := k.Allows(SecretDeliveryPermission, machineID); !ok {
		return false, why
	}
	return k.Allows(PermVaultRead, "")
}

// Machines: where the key has perm (every machine for a permission
// without a machine scope that it has).
func (k KeyAccess) Machines(perm string) MachineSet {
	out := MachineSet{IDs: map[string]bool{}}
	p, known := permIndex[perm]
	for _, g := range k.Grants() {
		if !known || !k.granted(g, perm) {
			continue
		}
		k.addMachines(&out, p, g)
	}
	return out
}

func (k KeyAccess) addMachines(out *MachineSet, p Permission, g AccessGrant) {
	if !p.scopedBy(ScopeByMachines) || g.Machines.All {
		out.All = true
		return
	}
	for _, id := range g.Machines.IDs {
		out.IDs[id] = true
	}
	for _, grp := range k.Groups {
		if slices.Contains(g.Machines.Groups, grp.ID) {
			for _, id := range grp.Machines {
				out.IDs[id] = true
			}
		}
	}
}

// HubScopes: the scopes the hub serves the key's tokens. Without access,
// the role's (roles.go); with it, every scope one of its permissions
// gives (hubScopeOf), in HubScopes' order.
func (k KeyAccess) HubScopes() []string {
	if k.Access == nil {
		return RightsOf(k.Role).HubScopes
	}
	out := []string{}
	for _, sc := range HubScopes {
		if k.hasScope(sc) {
			out = append(out, sc)
		}
	}
	return out
}

func (k KeyAccess) hasScope(scope string) bool {
	for _, g := range k.Access {
		for _, p := range g.Allow {
			if hubScopeOf[p] == scope && k.granted(g, p) {
				return true
			}
		}
	}
	return false
}

// ScopeMachines: the machines whose data the hub serves the key under a
// hub scope (the union of the machines of the permissions giving it).
func (k KeyAccess) ScopeMachines(scope string) MachineSet {
	out := MachineSet{IDs: map[string]bool{}}
	for _, g := range k.Grants() {
		for _, name := range g.Allow {
			if hubScopeOf[name] != scope || !k.granted(g, name) {
				continue
			}
			k.addMachines(&out, permIndex[name], g)
		}
	}
	return out
}

// Resolved is the key's access with every group replaced by its members'
// ids (what the hub stores: admin_keys.access). nil without access.
func (k KeyAccess) Resolved() []AccessGrant {
	if k.Access == nil {
		return nil
	}
	out := make([]AccessGrant, 0, len(k.Access))
	for _, g := range k.Access {
		r := AccessGrant{Allow: slices.Clone(g.Allow), Logins: slices.Clone(g.Logins), Folders: slices.Clone(g.Folders)}
		if r.Allow == nil {
			r.Allow = []string{}
		}
		if g.Machines.All {
			r.Machines = AllMachines
		} else {
			ids := slices.Clone(g.Machines.IDs)
			for _, grp := range k.Groups {
				if slices.Contains(g.Machines.Groups, grp.ID) {
					ids = append(ids, grp.Machines...)
				}
			}
			slices.Sort(ids)
			r.Machines = MachineScope{IDs: slices.Compact(ids)}
			if r.Machines.IDs == nil {
				r.Machines.IDs = []string{}
			}
		}
		out = append(out, r)
	}
	return out
}

// ---- key set rules ----

// Access rule violations (KeySetRuleError.Code; fixture roles/access-keysets.json).
const (
	KeySetBadAccess         = "badAccess"         // a grant or group that doesn't have the shape
	KeySetUnknownGroup      = "unknownGroup"      // a grant names a group the set doesn't define
	KeySetDuplicateGroup    = "duplicateGroup"    // a group id twice
	KeySetRoleExceedsAccess = "roleExceedsAccess" // a key's role isn't a preset fully contained in its access
)

var (
	loginPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	maxIDLen     = 128
)

// validID: a group, machine or folder id: 1–128 characters, none of them
// space or control.
func validID(s string) bool {
	return s != "" && len(s) <= maxIDLen && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// CheckKeySet applies every key set rule to a new set signed by signer,
// against the set trusted now (signature, hub id and version are the
// caller's). On top of CheckKeySetRoles:
//   - a signer that can't manage access, which may only remove itself,
//     leaves every other key's access and the groups as they were
//     (notAllowed);
//   - groups and grants have their shape (badAccess, duplicateGroup), and
//     a grant names only groups of the set (unknownGroup);
//   - every key with access has a role whose preset its access fully
//     contains: every permission of it on all machines, logins and
//     folders not limited (roleExceedsAccess).
func CheckKeySet(current, next KeySetPayload, signer string) error {
	if err := CheckKeySetRoles(current.Keys, next.Keys, signer); err != nil {
		return err
	}
	signerKey, _ := AccessOf(current.Keys, current.Groups, signer)
	if !signerKey.ManageAccess() {
		cur := map[string]AdminKey{}
		for _, k := range current.Keys {
			cur[k.KeyID] = k
		}
		if !sameGroups(current.Groups, next.Groups) {
			return keySetErr(KeySetNotAllowed, "only an owner can change groups")
		}
		for _, k := range next.Keys {
			if !sameAccess(cur[k.KeyID].Access, k.Access) {
				return keySetErr(KeySetNotAllowed, "only an owner can change access ("+short8(k.KeyID)+")")
			}
		}
	}
	return CheckAccess(next.Keys, next.Groups)
}

// CheckAccess applies the rules of CheckKeySet that need no previous set:
// known roles, the shape of grants and groups, and roleExceedsAccess. For
// a set trusted as a whole (an agent pinning the hub's latest set at
// enrollment).
func CheckAccess(keys []AdminKey, groups []AccessGroup) error {
	for _, k := range keys {
		if !KnownRole(k.Role) {
			return keySetErr(KeySetUnknownRole, k.Role)
		}
	}
	if err := checkAccessShape(keys, groups); err != nil {
		return err
	}
	for _, k := range keys {
		if k.Access != nil && !roleContained(k.Role, k.Access) {
			return keySetErr(KeySetRoleExceedsAccess, short8(k.KeyID)+" has role "+EffectiveRole(k.Role))
		}
	}
	return nil
}

func checkAccessShape(keys []AdminKey, groups []AccessGroup) error {
	defined := map[string]bool{}
	for _, g := range groups {
		if !validID(g.ID) || strings.TrimSpace(g.Name) == "" || len(g.Name) > 128 || strings.ContainsFunc(g.Name, unicode.IsControl) {
			return keySetErr(KeySetBadAccess, "group "+strconv.Quote(g.ID))
		}
		if defined[g.ID] {
			return keySetErr(KeySetDuplicateGroup, g.ID)
		}
		defined[g.ID] = true
		for _, m := range g.Machines {
			if !validID(m) {
				return keySetErr(KeySetBadAccess, "group "+g.ID+": machine id")
			}
		}
	}
	for _, k := range keys {
		for _, gr := range k.Access {
			for _, id := range gr.Machines.IDs {
				if !validID(id) {
					return keySetErr(KeySetBadAccess, short8(k.KeyID)+": machine id")
				}
			}
			for _, g := range gr.Machines.Groups {
				if !defined[g] {
					return keySetErr(KeySetUnknownGroup, short8(k.KeyID)+": "+g)
				}
			}
			if gr.Logins != nil && len(gr.Logins) == 0 || gr.Folders != nil && len(gr.Folders) == 0 {
				return keySetErr(KeySetBadAccess, short8(k.KeyID)+": an empty logins or folders list (leave it out: not limited)")
			}
			for _, l := range gr.Logins {
				if !loginPattern.MatchString(l) {
					return keySetErr(KeySetBadAccess, short8(k.KeyID)+": login "+strconv.Quote(l))
				}
			}
			for _, f := range gr.Folders {
				if !validID(f) {
					return keySetErr(KeySetBadAccess, short8(k.KeyID)+": folder id")
				}
			}
		}
	}
	return nil
}

// roleContained: every permission of the role's preset is granted on all
// machines, with logins (ssh.*) and folders (vault.*) not limited. Unknown
// permission names count for nothing.
func roleContained(role string, access []AccessGrant) bool {
	for _, pg := range Preset(role) {
		for _, perm := range pg.Allow {
			if !coveredEverywhere(access, perm) {
				return false
			}
		}
	}
	return true
}

func coveredEverywhere(access []AccessGrant, perm string) bool {
	p := permIndex[perm]
	for _, g := range access {
		if !slices.Contains(g.Allow, perm) ||
			p.scopedBy(ScopeByMachines) && !g.Machines.All ||
			p.scopedBy(ScopeByLogins) && g.Logins != nil ||
			p.scopedBy(ScopeByFolders) && g.Folders != nil {
			continue
		}
		return true
	}
	return false
}

func sameGroups(a, b []AccessGroup) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Name != b[i].Name || !slices.Equal(a[i].Machines, b[i].Machines) {
			return false
		}
	}
	return true
}

func sameAccess(a, b []AccessGrant) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if !slices.Equal(x.Allow, y.Allow) || x.Machines.All != y.Machines.All || !slices.Equal(x.Machines.Groups, y.Machines.Groups) ||
			!slices.Equal(x.Machines.IDs, y.Machines.IDs) || !sameOptional(x.Logins, y.Logins) || !sameOptional(x.Folders, y.Folders) {
			return false
		}
	}
	return true
}

func sameOptional(a, b []string) bool { return (a == nil) == (b == nil) && slices.Equal(a, b) }

// DroppedAccess: the new set drops another key's access, or the set's
// groups, without otherwise changing that key: what an app too old for
// access does when it re-signs a set (it doesn't know those fields). The
// hub refuses such a set (409, "update Paddock on this device") instead
// of letting it silently reset someone to their role. A new app that
// resets a key to a preset writes the preset's grants as its access.
// what is "access" (of keyID) or "groups"; "" when nothing was dropped.
func DroppedAccess(current, next KeySetPayload, signer string) (what, keyID string) {
	cur := map[string]AdminKey{}
	for _, k := range current.Keys {
		cur[k.KeyID] = k
	}
	for _, k := range next.Keys {
		c, ok := cur[k.KeyID]
		if !ok || k.KeyID == signer || c.Access == nil || k.Access != nil {
			continue
		}
		if c.PublicKey == k.PublicKey && c.DeviceName == k.DeviceName && EffectiveRole(c.Role) == EffectiveRole(k.Role) {
			return "access", k.KeyID
		}
	}
	if len(current.Groups) > 0 && next.Groups == nil {
		return "groups", ""
	}
	return "", ""
}
