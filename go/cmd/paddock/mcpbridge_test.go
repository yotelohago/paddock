package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The stdio bridge forwards each line, prints answers, stays quiet for
// notifications and turns hub errors into JSON-RPC errors for requests.
func TestBridge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mt_x.y" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"id"`) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"))
	}))
	defer srv.Close()
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
	var out bytes.Buffer
	if err := bridge(context.Background(), srv.Client(), srv.URL+"/mcp", "mt_x.y", in, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n" {
		t.Fatalf("out %q", out.String())
	}
	out.Reset()
	bridge(context.Background(), srv.Client(), srv.URL+"/mcp", "mt_wrong.z", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}`+"\n"), &out)
	if !strings.Contains(out.String(), `"id":7`) || !strings.Contains(out.String(), "401") {
		t.Fatalf("error reply %q", out.String())
	}
}
