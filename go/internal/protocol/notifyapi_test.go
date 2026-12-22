package protocol

import (
	"strings"
	"testing"
)

func TestNotifyRequestValidate(t *testing.T) {
	ok := NotifyRequest{Title: " Backup done ", Message: "**ok**", Group: "backups"}.Normalized()
	if err := ok.Validate(); err != nil || ok.Priority != PriorityNormal || ok.Title != "Backup done" {
		t.Fatalf("%+v %v", ok, err)
	}
	bad := []NotifyRequest{
		{Title: "", Message: "x"},
		{Title: "x", Message: "  "},
		{Title: "two\nlines", Message: "x"},
		{Title: strings.Repeat("t", MaxNotifyTitle+1), Message: "x"},
		{Title: "x", Message: strings.Repeat("m", MaxNotifyMessage+1)},
		{Title: "x", Message: "x", Priority: "urgent"},
		{Title: "x", Message: "x", Group: "has space"},
		{Title: "x", Message: "x", Group: "-leading"},
		{Title: "x", Message: "x", Group: strings.Repeat("g", MaxNotifyGroup+1)},
	}
	for i, r := range bad {
		if r.Normalized().Validate() == nil {
			t.Errorf("case %d accepted: %+v", i, r)
		}
	}
	// Multi-byte text counts characters, not bytes.
	if err := (NotifyRequest{Title: strings.Repeat("é", MaxNotifyTitle), Message: "x"}).Normalized().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyTokenRequestValidate(t *testing.T) {
	if (NotifyTokenRequest{Name: "Scripts", ExpiresInDays: 3650}).Validate() != nil {
		t.Fatal("10 years refused")
	}
	for _, r := range []NotifyTokenRequest{{Name: "", ExpiresInDays: 1}, {Name: "x", ExpiresInDays: 0}, {Name: "x", ExpiresInDays: 3651}} {
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
