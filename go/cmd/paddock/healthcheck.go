package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// hubHealthcheck asks the hub on this machine for /readyz (database
// reachable). For a container HEALTHCHECK: distroless images have no curl.
// With TLS on it pins the hub's own key from its data directory.
func hubHealthcheck(ctx context.Context) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("PADDOCK_LISTEN %q: %w", cfg.Listen, err)
	}
	client, scheme := &http.Client{Timeout: 5 * time.Second}, "http"
	if cfg.TLS {
		fp, err := tlspin.ReadFingerprint(filepath.Dir(cfg.DBPath))
		if cfg.TLSCert != "" {
			fp, err = tlspin.CertFileFingerprint(cfg.TLSCert)
		}
		if err != nil {
			return fmt.Errorf("hub key: %w", err)
		}
		client, scheme = tlspin.HTTPClient(fp, 5*time.Second), "https"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", scheme+"://"+net.JoinHostPort("127.0.0.1", port)+"/readyz", nil)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hub answered %s", resp.Status)
	}
	return nil
}
