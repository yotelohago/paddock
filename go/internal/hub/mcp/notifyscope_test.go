package mcp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A notification token is not an MCP token, even with its prefix rewritten.
func TestNotifyTokenRefused(t *testing.T) {
	s, _ := testServer(t)
	plain, rec := auth.NewToken(auth.PrefixNotify)
	rec.CreatedAt = s.Clock.Now()
	if err := s.Store.CreateMCPToken(context.Background(), store.MCPToken{TokenRecord: rec, Name: "scripts", Scopes: []string{protocol.ScopeNotify},
		ExpiresAt: s.Clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{plain, "mt_" + strings.TrimPrefix(plain, "nt_")} {
		if w := send(t, s, tok, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s…: %d", tok[:3], w.Code)
		}
	}
}
