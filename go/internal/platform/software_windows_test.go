package platform

import (
	"context"
	"testing"
)

// Windows CI runners have plenty of programs installed.
func TestWindowsSoftware(t *testing.T) {
	list, err := windowsSoftware(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 5 {
		t.Fatalf("only %d programs: %+v", len(list), list)
	}
	for _, s := range list {
		if s.Name == "" || s.Source != "windows" {
			t.Fatalf("%+v", s)
		}
	}
}
