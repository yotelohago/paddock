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
	if _, pin := SplitCode(code); pin != PinPart(fp) || PinPart("SHA256:"+strings.ToUpper(fp)) != pin {
		t.Fatalf("pin half %q vs %q", pin, PinPart(fp))
	}
	if c, _ := NewPairingCode(""); len(c) != 9 {
		t.Fatalf("no-TLS code %q", c)
	}
	// Known vector so the Swift app computes the same pin half.
	if got := PinPart("0000000000" + strings.Repeat("f", 54)); got != "00000000" {
		t.Fatalf("vector: %s", got)
	}
	if got := PinPart("ffffffffff" + strings.Repeat("0", 54)); got != "ZZZZZZZZ" {
		t.Fatalf("vector: %s", got)
	}
}

func TestPinPartFixture(t *testing.T) {
	var f struct{ Fingerprint, PinPart string }
	b, err := os.ReadFile("../../../../protocol/fixtures/tls/hub-cert.json")
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(b, &f)
	if got := PinPart(f.Fingerprint); got != f.PinPart {
		t.Fatalf("PinPart = %s, fixture says %s", got, f.PinPart)
	}
}
