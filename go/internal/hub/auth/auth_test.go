package auth

import (
	"encoding/json"
	"github.com/yotelohago/paddock/go/internal/hub/public"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestTokenRoundTrip(t *testing.T) {
	tok, rec := NewToken(PrefixAgent)
	if strings.Contains(string(rec.Hash), tok) {
		t.Fatal("plaintext leaked into hash")
	}
	id, secret, ok := ParseToken(PrefixAgent, tok)
	if !ok || id != rec.ID {
		t.Fatalf("parse: %q %v", id, ok)
	}
	if !Verify(rec, secret) {
		t.Fatal("verify failed")
	}
	if Verify(rec, secret+"x") {
		t.Fatal("verify accepted wrong secret")
	}
	if _, _, ok := ParseToken(PrefixEnrollment, tok); ok {
		t.Fatal("wrong prefix accepted")
	}
	for _, bad := range []string{"", "at_", "at_abc", "at_.x", "at_abc."} {
		if _, _, ok := ParseToken(PrefixAgent, bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestStaticAdmin(t *testing.T) {
	a := NewStaticAdmin("s3cret")
	r := httptest.NewRequest("GET", "/", nil)
	if _, ok := a.Authenticate(r); ok {
		t.Fatal("no header accepted")
	}
	r.Header.Set("Authorization", "Bearer wrong")
	if _, ok := a.Authenticate(r); ok {
		t.Fatal("wrong token accepted")
	}
	r.Header.Set("Authorization", "Bearer s3cret")
	if actor, ok := a.Authenticate(r); !ok || actor != "admin" {
		t.Fatal("right token rejected")
	}
}

func TestStaticTokenRefusedOnPublicListener(t *testing.T) {
	a := &Tokens{Static: NewStaticAdmin("s3cret-s3cret-16")}
	var lan, pub bool
	h := public.NewGuard().Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := a.Resolve(r)
		pub = err == nil
	}))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer s3cret-s3cret-16")
	p, err := a.Resolve(r)
	lan = err == nil && p.Static()
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !lan || pub {
		t.Fatalf("static token: LAN ok=%v (want true), public ok=%v (want false)", lan, pub)
	}
}

func TestPairingCode(t *testing.T) {
	fp := "9f3a12bc" + strings.Repeat("0", 56)
	code, rec := NewPairingCode(fp)
	if len(code) != 19 || strings.Count(code, "-") != 3 {
		t.Fatalf("code %q", code)
	}
	if !VerifyCode(rec, code) || !VerifyCode(rec, strings.ToLower(strings.ReplaceAll(code, "-", " "))) {
		t.Fatal("normalized code rejected")
	}
	if VerifyCode(rec, "AAAA-AAAA-"+code[10:]) {
		t.Fatal("wrong secret accepted")
	}
	secret, pin := SplitCode(code)
	if pin != PinPart(secret, fp) || PinPart(secret, "SHA256:"+strings.ToUpper(fp)) != pin {
		t.Fatalf("pin half %q vs %q", pin, PinPart(secret, fp))
	}
	if c, _ := NewPairingCode(""); len(c) != 9 {
		t.Fatalf("no-TLS code %q", c)
	}
	if PinPart(secret, "9f3a12bc") != "" {
		t.Fatal("a fingerprint prefix makes a pin half")
	}
}

// The pin half is fresh per code: it can't be computed from the hub's
// (public, long-lived) fingerprint alone. Two codes for the same hub have
// unrelated pin halves, and the old derivation (the fingerprint's first 40
// bits) isn't it.
func TestPinHalfIsBoundToTheSecret(t *testing.T) {
	fp := "95e967bb416e8f415905b78bc34cc1e8a2d6b2dc7fdc6a3b3bcf6ffe1089f71f"
	pins := map[string]bool{}
	for range 20 {
		code, _ := NewPairingCode(fp)
		_, pin := SplitCode(code)
		pins[pin] = true
		if pin == "JQMPFET1" { // encode40(fingerprint[:5])
			t.Fatal("the pin half is the fingerprint's prefix")
		}
	}
	if len(pins) < 19 {
		t.Fatalf("pin halves repeat: %d distinct of 20", len(pins))
	}
}

// Shared vectors (Swift and Kotlin check the same file).
func TestPinPartFixture(t *testing.T) {
	var f struct {
		Cases []struct{ Fingerprint, Secret, Pin, Code string }
	}
	b, err := os.ReadFile("../../../../protocol/fixtures/tls/pairing-pins.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	for _, c := range f.Cases {
		if got := PinPart(c.Secret, c.Fingerprint); got != c.Pin {
			t.Errorf("PinPart(%s, %s) = %s, fixture says %s", c.Secret, c.Fingerprint, got, c.Pin)
		}
		secret, pin := SplitCode(c.Code)
		if secret != c.Secret || pin != c.Pin || PinPart(secret, c.Fingerprint) != pin {
			t.Errorf("code %q: secret %s pin %s", c.Code, secret, pin)
		}
	}
}
