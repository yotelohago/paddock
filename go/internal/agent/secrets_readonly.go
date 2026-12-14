//go:build readonly

package agent

import (
	"context"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Read-only agents don't accept machine secrets: no keys, nothing written.
type secretStore struct{}

func (a *Agent) initSecrets()                                    {}
func (a *Agent) handleSecrets(context.Context, protocol.Secrets) {}
func (a *Agent) decorateInventory(*protocol.Inventory)           {}
