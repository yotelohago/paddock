package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseContainerArgsFixtures(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "..", "protocol", "fixtures", "http", "containerArgs*.json"))
	if len(files) < 4 {
		t.Fatalf("fixtures: %v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if _, err := ParseContainerArgs(b); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
}

func TestParseContainerArgsRefuses(t *testing.T) {
	bad := []string{
		`{"engine":"docker","action":"start"}`,
		`{"engine":"docker","action":"start","container":"-rf"}`,
		`{"engine":"docker","action":"start","container":"a b"}`,
		`{"engine":"lxc","action":"start","container":"web"}`,
		`{"engine":"docker@","action":"start","container":"web"}`,
		`{"engine":"docker","action":"exec","container":"web"}`,
		`{"engine":"docker","action":"start","container":"web","extra":1}`,
		`{"engine":"docker","action":"imagePull","image":"--privileged"}`,
		`{"engine":"docker","action":"imagePull","image":"../etc/passwd"}`,
		`{"engine":"docker","action":"composeUp","project":"Shop;rm"}`,
		`{"engine":"docker","action":"composeUp","project":"-p"}`,
		`{"engine":"docker","action":"run"}`,
		`{"engine":"docker","action":"run","run":{"image":"-x"}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","ports":["80;id"]}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","env":["1BAD=x"]}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","env":["A=b\nc"]}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","volumes":["--privileged"]}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","restart":"sometimes"}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","name":"-it"}}`,
		`{"engine":"docker","action":"run","run":{"image":"nginx","args":["a\u0000b"]}}`,
	}
	for _, s := range bad {
		if _, err := ParseContainerArgs(json.RawMessage(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	good := []string{
		`{"engine":"podman@alex","action":"kill","container":"f03e53491aa6"}`,
		`{"engine":"docker@ana.orbstack","action":"remove","container":"web","force":true}`,
		`{"engine":"docker","action":"imagePull","image":"ghcr.io/example/app@sha256:abc"}`,
		`{"engine":"docker","action":"run","run":{"image":"redis:7","ports":["127.0.0.1:6379:6379/tcp","[::1]:8080:80","9000-9001:9000-9001"],"restart":"on-failure:3"}}`,
	}
	for _, s := range good {
		if _, err := ParseContainerArgs(json.RawMessage(s)); err != nil {
			t.Errorf("refused %s: %v", s, err)
		}
	}
}

func TestRunArgv(t *testing.T) {
	r := ContainerRunSpec{Image: "nginx:1.27", Name: "web", Ports: []string{"8080:80"}, Env: []string{"A=b c"},
		Volumes: []string{"d:/data"}, Restart: "always", Args: []string{"--memory", "256m"}, Command: []string{"nginx", "-g", "daemon off;"}}
	want := "run|-d|--name|web|-p|8080:80|-e|A=b c|-v|d:/data|--restart|always|--memory|256m|nginx:1.27|nginx|-g|daemon off;"
	if got := strings.Join(r.RunArgv(), "|"); got != want {
		t.Fatalf("%s", got)
	}
	if !reflect.DeepEqual(ContainerRunSpec{Image: "x"}.RunArgv(), []string{"run", "-d", "x"}) {
		t.Fatal("minimal")
	}
	if EngineKindOf("podman@alex") != "podman" || EngineKindOf("docker") != "docker" {
		t.Fatal("kind")
	}
}
