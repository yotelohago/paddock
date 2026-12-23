package signing

import (
	"encoding/json"
	"os"
	"testing"
)

// The verification code matches the shared fixture (Swift and Kotlin check the same file).
func TestVerificationCodeFixture(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/fixtures/roles/verification-codes.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Type  string `json:"type"`
		Cases []struct {
			HubID     string `json:"hubId"`
			PublicKey string `json:"publicKey"`
			Code      string `json:"code"`
			Display   string `json:"display"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Type != VerificationCodeType || len(f.Cases) == 0 {
		t.Fatalf("fixture: %q, %d cases", f.Type, len(f.Cases))
	}
	for _, c := range f.Cases {
		if got := VerificationCode(c.HubID, c.PublicKey); got != c.Code {
			t.Errorf("%s %.12s: got %q, want %q", c.HubID, c.PublicKey, got, c.Code)
		}
		if got := VerificationCodeDisplay(c.Code); got != c.Display {
			t.Errorf("display %q: got %q, want %q", c.Code, got, c.Display)
		}
	}
}
