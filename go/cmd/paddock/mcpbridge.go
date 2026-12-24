package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// mcpBridge is `paddock mcp`: a stdio MCP server for clients that only speak
// stdio. It forwards each JSON-RPC line from stdin to the hub's /mcp
// (pinned TLS, like the other clients) and writes the answers to stdout.
// The token comes from a file or the environment, never the command line
// (where other users could see it in the process list).
func mcpBridge(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	hub := fs.String("hub", config.Getenv("PADDOCK_MCP_HUB"), "hub URL, e.g. https://hub.example:8080 (PADDOCK_MCP_HUB)")
	fp := fs.String("hub-fingerprint", config.Getenv("PADDOCK_MCP_FINGERPRINT"), "the hub's key fingerprint to pin (PADDOCK_MCP_FINGERPRINT)")
	ca := fs.String("hub-ca", config.Getenv("PADDOCK_MCP_CA"), "trust by certificate authority instead: system or a PEM file (PADDOCK_MCP_CA)")
	tokenFile := fs.String("token-file", "", "file holding the mt_ token (or PADDOCK_MCP_TOKEN / PADDOCK_MCP_TOKEN_FILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token := config.Getenv("PADDOCK_MCP_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(config.ExpandHome(*tokenFile))
		if err != nil {
			return fmt.Errorf("token file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if *hub == "" || token == "" {
		return errors.New("paddock mcp needs --hub and a token (--token-file, PADDOCK_MCP_TOKEN or PADDOCK_MCP_TOKEN_FILE)")
	}
	if err := agent.CheckHubURL(*hub); err != nil {
		return fmt.Errorf("--hub: %w", err) // the token mustn't cross the network in clear
	}
	if !strings.HasPrefix(token, "mt_") {
		return errors.New("that isn't an MCP token (mt_…); create one in the app: Settings → hub → LLM Access")
	}
	client, err := tlspin.Client(*fp, *ca, 60*time.Second)
	if err != nil {
		return err
	}
	url := strings.TrimRight(*hub, "/") + "/mcp"
	return bridge(ctx, client, url, token, os.Stdin, os.Stdout)
}

func bridge(ctx context.Context, client *http.Client, url, token string, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	w := bufio.NewWriter(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var probe struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(line, &probe)
		resp, err := post(ctx, client, url, token, line)
		if err != nil {
			fmt.Fprintln(os.Stderr, "paddock mcp:", err)
			resp = errorReply(probe.ID, err.Error())
		}
		if len(resp) > 0 {
			w.Write(bytes.TrimSpace(resp))
			w.WriteByte('\n')
			if err := w.Flush(); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func post(ctx context.Context, client *http.Client, url, token string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	switch {
	case res.StatusCode == http.StatusAccepted:
		return nil, nil
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("hub answered %d: %s", res.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

// errorReply turns a transport error into a JSON-RPC error for requests (a
// notification gets nothing back).
func errorReply(id json.RawMessage, msg string) []byte {
	if len(id) == 0 || string(id) == "null" {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": msg}})
	return b
}
