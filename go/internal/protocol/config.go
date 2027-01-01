package protocol

import "fmt"

// AgentConfig is agent.json (agentConfig.schema.json). It never contains secrets.
type AgentConfig struct {
	HubURL             string `json:"hubURL"`
	HubCertFingerprint string `json:"hubCertFingerprint,omitempty"`
	// HubCA: trust the hub by certificate authority instead of a pinned key
	// (corporate certificate, or TLS ended at a load balancer): "system" (the
	// OS store) or a PEM file path. Ignored when HubCertFingerprint is set.
	HubCA                string `json:"hubCA,omitempty"`
	LimaUser             string `json:"limaUser,omitempty"`
	BrewUser             string `json:"brewUser,omitempty"`
	HeartbeatIntervalSec int    `json:"heartbeatIntervalSec"`
	InventoryIntervalSec int    `json:"inventoryIntervalSec"`
	BufferMaxHours       int    `json:"bufferMaxHours"`
	BufferMaxMB          int    `json:"bufferMaxMB"`
	ReconnectMaxSec      int    `json:"reconnectMaxSec"`
}

// Limit mirrors minimum/maximum/default in a JSON Schema; config_test.go checks
// these tables against protocol/schema so the hub, agent and app can't drift.
type Limit struct{ Min, Max, Default int }

var AgentConfigLimits = map[string]Limit{
	"heartbeatIntervalSec": {5, 300, 15},
	"inventoryIntervalSec": {3600, 604800, 21600},
	"bufferMaxHours":       {1, 336, 24},
	"bufferMaxMB":          {1, 1024, 10},
	"reconnectMaxSec":      {5, 600, 60},
}

var HubSettingsLimits = map[string]Limit{
	"unresponsiveAfterSec": {10, 3600, 45},
	"offlineAfterSec":      {30, 86400, 120},
	"disconnectGraceSec":   {0, 60, 3},
	"commandRetentionDays": {0, 3650, 0},
	"auditRetentionDays":   {0, 3650, 0},
}

func DefaultAgentConfig() AgentConfig {
	l := AgentConfigLimits
	return AgentConfig{
		HeartbeatIntervalSec: l["heartbeatIntervalSec"].Default, InventoryIntervalSec: l["inventoryIntervalSec"].Default,
		BufferMaxHours: l["bufferMaxHours"].Default, BufferMaxMB: l["bufferMaxMB"].Default, ReconnectMaxSec: l["reconnectMaxSec"].Default,
	}
}

func DefaultHubSettings() HubSettings {
	l := HubSettingsLimits
	return HubSettings{UnresponsiveAfterSec: l["unresponsiveAfterSec"].Default, OfflineAfterSec: l["offlineAfterSec"].Default, DisconnectGraceSec: l["disconnectGraceSec"].Default}
}

func checkRange(limits map[string]Limit, name string, v int) error {
	l := limits[name]
	if v < l.Min || v > l.Max {
		return fmt.Errorf("%s must be between %d and %d (got %d)", name, l.Min, l.Max, v)
	}
	return nil
}

func (c AgentConfig) Validate() error {
	for name, v := range map[string]int{
		"heartbeatIntervalSec": c.HeartbeatIntervalSec, "inventoryIntervalSec": c.InventoryIntervalSec,
		"bufferMaxHours": c.BufferMaxHours, "bufferMaxMB": c.BufferMaxMB, "reconnectMaxSec": c.ReconnectMaxSec,
	} {
		if err := checkRange(AgentConfigLimits, name, v); err != nil {
			return err
		}
	}
	return nil
}

func (h HubSettings) Validate() error {
	for name, v := range map[string]int{
		"unresponsiveAfterSec": h.UnresponsiveAfterSec, "offlineAfterSec": h.OfflineAfterSec, "disconnectGraceSec": h.DisconnectGraceSec,
		"commandRetentionDays": h.CommandRetentionDays, "auditRetentionDays": h.AuditRetentionDays,
	} {
		if err := checkRange(HubSettingsLimits, name, v); err != nil {
			return err
		}
	}
	if h.OfflineAfterSec <= h.UnresponsiveAfterSec {
		return fmt.Errorf("offlineAfterSec must be greater than unresponsiveAfterSec")
	}
	return validHubName(h.HubName())
}
