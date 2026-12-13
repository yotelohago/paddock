//go:build !readonly

package agent

import "github.com/yotelohago/paddock/go/internal/protocol"

func (a *Agent) refuseReadOnly(protocol.Command) {}
