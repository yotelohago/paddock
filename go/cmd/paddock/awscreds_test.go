package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeApp(t *testing.T, answer string) (string, chan string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "aws.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			got <- line
			c.Write([]byte(answer + "\n"))
			c.Close()
		}
	}()
	return sock, got
}

func TestAWSCredentialsFromApp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Paddock app's socket is macOS only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sock, got := fakeApp(t, `{"Version":1,"AccessKeyId":"ASIAEXAMPLE0000000","SecretAccessKey":"secretsecretsecret","SessionToken":"tok","Expiration":"2026-12-14T20:00:00Z"}`)
	out, err := askApp(ctx, sock, "personal", nil)
	if err != nil {
		t.Fatal(err)
	}
	if req := <-got; strings.TrimSpace(req) != `{"profile":"personal"}` {
		t.Fatalf("request %q", req)
	}
	var c processCreds
	json.Unmarshal(out, &c)
	if c.Version != 1 || c.AccessKeyID != "ASIAEXAMPLE0000000" || c.SessionToken != "tok" {
		t.Fatalf("out %s", out)
	}

	sock2, _ := fakeApp(t, `{"error":"sign-in needed"}`)
	if _, err := askApp(ctx, sock2, "personal", nil); err == nil || !strings.Contains(err.Error(), "sign-in needed") {
		t.Fatalf("error answer: %v", err)
	}
	sock3, _ := fakeApp(t, `{"Version":1,"AccessKeyId":""}`)
	if _, err := askApp(ctx, sock3, "p", nil); err == nil {
		t.Fatal("incomplete credentials accepted")
	}
	started := false
	if _, err := askApp(ctx, filepath.Join(t.TempDir(), "none.sock"), "p", func() bool { started = true; return false }); err == nil || !started {
		t.Fatalf("no app: %v started=%v", err, started)
	}
	if awsProfileRe.MatchString("a b") || awsProfileRe.MatchString("x;rm") || !awsProfileRe.MatchString("prod-admin.eu_1") {
		t.Fatal("profile names")
	}
}
