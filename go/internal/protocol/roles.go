package protocol

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// Roles (SPEC §34.2). A role lives in the signed admin key set, on each key
// entry, so only a key allowed to manage access can change it, and the hub
// can never grant power: agents enforce commands against the set they
// trust, clients verify vault writes against it, and the hub only derives
// its own read scopes from it.
//
// This file is the single Go copy of the role → rights table and the command
// classification. apple/Sources/PaddockProtocol/Roles.swift mirrors it, and
// both are checked against protocol/fixtures/roles/rights.json.

// Built-in roles. An absent role means owner, so key sets signed before
// roles existed keep meaning what they meant. RoleNone (SPEC §34.4) grants
// nothing by itself: it is the floor of a device limited to what its access
// grants (some machines, no vault). Verifiers too old to know it refuse the
// whole key set (an unknown role), so the hub and the apps refuse a set that
// gives a key "none" while an agent without CapabilityAccess is enrolled.
const (
	RoleOwner       = "owner"
	RoleAdmin       = "admin"
	RoleOperator    = "operator"
	RoleViewer      = "viewer"
	RoleVaultReader = "vaultReader"
	RoleNone        = "none"
)

// Roles lists the built-in roles, most powerful first.
var Roles = []string{RoleOwner, RoleAdmin, RoleOperator, RoleViewer, RoleVaultReader, RoleNone}

// Command classes: what a command can do to a machine.
const (
	ClassRead        = "read"        // look, nothing changes (refresh inventory)
	ClassActions     = "actions"     // reversible, non-destructive (lock, No Sleep, check updates, start/restart)
	ClassDestructive = "destructive" // takes something down or away (reboot, shutdown, install updates, stop, remove, kill)
	ClassShell       = "shell"       // runs arbitrary code or grants a login (shell, run a container, install an SSH key)
)

// CommandClasses lists every class, least powerful first.
var CommandClasses = []string{ClassRead, ClassActions, ClassDestructive, ClassShell}

// Hub scopes: what the hub serves an admin token. The hub derives a token's
// scopes from its key's role in the latest signed key set, never from a
// request.
const (
	ScopeFleet        = "fleet"        // machines, inventory, live views, processes, containers, software
	ScopeAlarms       = "alarms"       // alarms, alarm rules (read), notifications
	ScopeHistory      = "history"      // status, traffic and metrics history, command history and output, load tests
	ScopeActivity     = "activity"     // audit log, LLM proposals
	ScopeVaultBlob    = "vaultBlob"    // GET the (encrypted) vault document
	ScopeVaultWrite   = "vaultWrite"   // PUT the vault document
	ScopeOperate      = "operate"      // acknowledge and snooze alarms, reject proposals, start load tests
	ScopeManageHub    = "manageHub"    // hub settings, tokens, enrollment, machine records, integrations
	ScopeManageAccess = "manageAccess" // decline other devices, vault rollback, backups (signed); key sets are checked by their signature
)

// HubScopes lists every scope.
var HubScopes = []string{ScopeFleet, ScopeAlarms, ScopeHistory, ScopeActivity, ScopeVaultBlob, ScopeVaultWrite,
	ScopeOperate, ScopeManageHub, ScopeManageAccess}

// Rights is what one role may do.
type Rights struct {
	ManageAccess bool     `json:"manageAccess"`
	Commands     []string `json:"commands"` // command classes
	VaultRead    bool     `json:"vaultRead"`
	VaultWrite   bool     `json:"vaultWrite"`
	HubScopes    []string `json:"hubScopes"`
}

var readScopes = []string{ScopeFleet, ScopeAlarms, ScopeHistory, ScopeActivity}

// roleRights is THE table (mirrored in Swift; fixture roles/rights.json).
var roleRights = map[string]Rights{
	RoleOwner: {ManageAccess: true, Commands: CommandClasses, VaultRead: true, VaultWrite: true,
		HubScopes: HubScopes},
	RoleAdmin: {Commands: CommandClasses, VaultRead: true, VaultWrite: true,
		HubScopes: append(slices.Clone(readScopes), ScopeVaultBlob, ScopeVaultWrite, ScopeOperate, ScopeManageHub)},
	RoleOperator: {Commands: []string{ClassRead, ClassActions}, VaultRead: true,
		HubScopes: append(slices.Clone(readScopes), ScopeVaultBlob, ScopeOperate)},
	RoleViewer: {Commands: []string{ClassRead},
		HubScopes: slices.Clone(readScopes)},
	RoleVaultReader: {Commands: []string{}, VaultRead: true,
		HubScopes: []string{ScopeVaultBlob}},
	RoleNone: {Commands: []string{}, HubScopes: []string{}},
}

// EffectiveRole: an absent role is owner (key sets from before roles).
func EffectiveRole(role string) string {
	if role == "" {
		return RoleOwner
	}
	return role
}

// RightsOf returns a role's rights. "" is owner; an unknown role (from a
// newer app) has no rights at all.
func RightsOf(role string) Rights {
	r, ok := roleRights[EffectiveRole(role)]
	if !ok {
		return Rights{Commands: []string{}, HubScopes: []string{}}
	}
	return Rights{ManageAccess: r.ManageAccess, Commands: slices.Clone(r.Commands), VaultRead: r.VaultRead,
		VaultWrite: r.VaultWrite, HubScopes: slices.Clone(r.HubScopes)}
}

// KnownRole: one of the built-in roles, or "" (owner).
func KnownRole(role string) bool { _, ok := roleRights[EffectiveRole(role)]; return ok }

// AllowsCommand: the role may run commands of this class.
func (r Rights) AllowsCommand(class string) bool { return slices.Contains(r.Commands, class) }

// HasScope: the hub serves this scope to the role's tokens.
func (r Rights) HasScope(scope string) bool { return slices.Contains(r.HubScopes, scope) }

// CommandAction reads args.action for classification and dispatch, so both
// always see the same value. Go's JSON decoding matches struct fields case-
// insensitively (the last match wins) while a map lookup is exact, so args
// like {"action":"stop","Action":"start"} could classify as one action and
// run as another. ok is false (the caller treats it as shell, or refuses to
// run it) when args isn't a JSON object, has a key other than "action" that
// equals it case-insensitively, has "action" twice, or action isn't a
// string. Absent args or an absent action give "", true.
func CommandAction(args json.RawMessage) (action string, ok bool) {
	if len(bytes.TrimSpace(args)) == 0 {
		return "", true
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", false
	}
	seen := false
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return "", false
		}
		key, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return "", false
		}
		if !strings.EqualFold(key, "action") { // the same folding encoding/json uses
			continue
		}
		if key != "action" || seen {
			return "", false
		}
		seen = true
		if json.Unmarshal(v, &action) != nil {
			return "", false
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false // trailing data
	}
	return action, true
}

// CommandClass classifies a command by kind and args. Anything unknown (a
// kind or action from a newer app, or args that don't parse) is shell, the
// most powerful class, so a new kind is never allowed by accident. The
// action comes from CommandAction, which the agent dispatches from too.
func CommandClass(kind string, args json.RawMessage) string {
	action := func() string {
		a, ok := CommandAction(args)
		if !ok {
			return "\x00" // ambiguous or unparseable
		}
		return a
	}
	switch kind {
	case KindRefreshInventory:
		return ClassRead
	case KindCheckUpdates, KindLockScreen, KindNoSleep, KindWakeOnLan, KindPowerSettings:
		return ClassActions
	case KindInstallUpdates, KindReboot, KindShutdown, KindKillProcess, KindSetConfig, KindResetConfig, KindUpdateAgent:
		return ClassDestructive
	case KindShell, KindInstallSSHKey:
		return ClassShell
	case KindLimaCtl:
		switch action() {
		case "start", "restart":
			return ClassActions
		case "stop":
			return ClassDestructive
		}
	case KindContainer:
		switch action() {
		case ContainerStart, ContainerRestart, ContainerImagePull, ContainerComposeUp, ContainerComposeRestart, ContainerComposePull:
			return ClassActions
		case ContainerStop, ContainerKill, ContainerRemove, ContainerImageRemove, ContainerComposeDown:
			return ClassDestructive
		case ContainerRun:
			return ClassShell
		}
	}
	return ClassShell
}

// SecretDeliveryClass is the class a signed machine-secret bundle needs
// (SPEC §26): it writes a file on the machine and may restart a service.
// The signer also needs vault read.
const SecretDeliveryClass = ClassDestructive

// AllowsSecretDelivery: the role may assign, rotate or remove machine secrets.
func (r Rights) AllowsSecretDelivery() bool {
	return r.VaultRead && r.AllowsCommand(SecretDeliveryClass)
}

// CapabilityRoles is the agentInstall capability of agents that enforce
// roles (apps show "agent too old to enforce roles" without it).
const CapabilityRoles = "roles"

// ---- key set rules ----

// Key set rule violations (KeySetRuleError.Code; fixture roles/keysets.json).
const (
	KeySetSignerUnknown = "signerUnknown" // the signer isn't in the current set
	KeySetNotAllowed    = "notAllowed"    // the signer can't manage access, and the set isn't only its own removal
	KeySetNoOwner       = "noOwner"       // the new set has no owner left
	KeySetImplicitOwner = "implicitOwner" // a key with a role lost it (absent = owner) without saying "owner"
	KeySetUnknownRole   = "unknownRole"   // a role this version doesn't know
	KeySetEmpty         = "empty"         // no keys
	KeySetDuplicateKey  = "duplicateKey"  // a key id twice
)

// KeySetRuleError is a key set that breaks a role rule.
type KeySetRuleError struct{ Code, Detail string }

func (e *KeySetRuleError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

func keySetErr(code, detail string) error { return &KeySetRuleError{code, detail} }

// CheckKeySetRoles applies the role rules (SPEC §34.2) to a new key set
// signed by signer, against the set trusted now. The signature, hub id and
// version are checked by the caller; this is the part every verifier (hub,
// agent, apps) shares:
//   - the signer is in the current set;
//   - a signer whose current role can manage access may sign any set that
//     keeps at least one owner;
//   - any other signer may only remove itself: the new set is exactly the
//     current one without the signer's key (leaving a hub);
//   - every role is a known one, and a key that has a role now can only
//     become owner by saying "owner" (an app too old to know roles would
//     otherwise drop every role and make everyone owner).
func CheckKeySetRoles(current, next []AdminKey, signer string) error {
	if len(next) == 0 {
		return keySetErr(KeySetEmpty, "")
	}
	seen := map[string]bool{}
	for _, k := range next {
		if seen[k.KeyID] {
			return keySetErr(KeySetDuplicateKey, short8(k.KeyID))
		}
		seen[k.KeyID] = true
		if !KnownRole(k.Role) {
			return keySetErr(KeySetUnknownRole, k.Role)
		}
	}
	var signerKey *AdminKey
	cur := map[string]AdminKey{}
	for i, k := range current {
		cur[k.KeyID] = k
		if k.KeyID == signer {
			signerKey = &current[i]
		}
	}
	if signerKey == nil {
		return keySetErr(KeySetSignerUnknown, short8(signer))
	}
	if !RightsOf(signerKey.Role).ManageAccess {
		if !isOnlySelfRemoval(current, next, signer) {
			return keySetErr(KeySetNotAllowed, "role "+EffectiveRole(signerKey.Role)+" can only remove its own key")
		}
	}
	owners := 0
	for _, k := range next {
		if EffectiveRole(k.Role) == RoleOwner {
			owners++
		}
		if c, ok := cur[k.KeyID]; ok && EffectiveRole(c.Role) != RoleOwner && k.Role == "" {
			return keySetErr(KeySetImplicitOwner, short8(k.KeyID)+" had role "+c.Role)
		}
	}
	if owners == 0 {
		return keySetErr(KeySetNoOwner, "")
	}
	return nil
}

// isOnlySelfRemoval: next is current minus signer, every other entry
// unchanged (public key, device name and role), so a device that leaves
// can't rename or re-key the others on its way out.
func isOnlySelfRemoval(current, next []AdminKey, signer string) bool {
	var want []AdminKey
	for _, k := range current {
		if k.KeyID != signer {
			want = append(want, k)
		}
	}
	if len(want) != len(next) {
		return false
	}
	byID := map[string]AdminKey{}
	for _, k := range next {
		byID[k.KeyID] = k
	}
	for _, k := range want {
		n, ok := byID[k.KeyID]
		if !ok || n.PublicKey != k.PublicKey || n.DeviceName != k.DeviceName || EffectiveRole(n.Role) != EffectiveRole(k.Role) {
			return false
		}
	}
	return true
}

// KeyRole finds a key's role in a set ("", false: not in it).
func KeyRole(keys []AdminKey, keyID string) (string, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return EffectiveRole(k.Role), true
		}
	}
	return "", false
}

// ParseScopes / JoinScopes: the hub stores a token's scopes comma-separated.
func ParseScopes(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func JoinScopes(s []string) string { return strings.Join(s, ",") }

func short8(id string) string { return id[:min(8, len(id))] }
