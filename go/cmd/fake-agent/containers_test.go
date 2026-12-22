package main

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestFakeDocker(t *testing.T) {
	var host string
	for i := 0; i < 50 && host == ""; i++ {
		if h := "mac-" + string(rune('a'+i%26)) + strings.Repeat("x", i/26); hasFakeDocker(h) {
			host = h
		}
	}
	a := &agent{hostname: host, rng: rand.New(rand.NewPCG(1, 2))}
	if a.docker() == nil {
		t.Fatal("no fake docker")
	}
	if _, err := a.applyContainer(json.RawMessage(`{"engine":"docker","action":"stop","container":"shop-web-1"}`)); err != nil {
		t.Fatal(err)
	}
	if e := a.docker().engine(); e.Running != 1 || e.Stopped != 2 {
		t.Fatalf("%+v", e)
	}
	if _, err := a.applyContainer(json.RawMessage(`{"engine":"docker","action":"remove","container":"shop-db-1"}`)); err == nil {
		t.Fatal("removing a running container needs force")
	}
	if _, err := a.applyContainer(json.RawMessage(`{"engine":"docker","action":"run","run":{"image":"redis:7","name":"cache"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.applyContainer(json.RawMessage(`{"engine":"docker","action":"start","container":"-x"}`)); err == nil {
		t.Fatal("bad args")
	}
}
