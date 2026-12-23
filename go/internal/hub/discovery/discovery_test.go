package discovery

import (
	"bytes"
	"testing"
)

func TestFromListenAndTXT(t *testing.T) {
	s, ok := FromListen("127.0.0.1:8080", "hub_1", "9f3a12bc0000000000000000000000000000000000000000000000000000beef", "mini-01.local")
	if !ok || !s.LocalOnly || s.Port != 8080 || s.Name != "Paddock hub on mini-01" {
		t.Fatalf("%+v", s)
	}
	if s2, _ := FromListen(":8443", "h", "", "x"); s2.LocalOnly || s2.Port != 8443 {
		t.Fatalf("%+v", s2)
	}
	if _, ok := FromListen("nonsense", "h", "", "x"); ok {
		t.Fatal("bad listen accepted")
	}
	txt := s.TXT()
	if len(txt) != 4 || txt[2] != "fp=9f3a12bc0000000000000000000000000000000000000000000000000000beef" || txt[3] != "tls=1" {
		t.Fatalf("%v", txt)
	}
	if got := EncodeTXT([]string{"v=1", "id=x"}); !bytes.Equal(got, []byte("\x03v=1\x04id=x")) {
		t.Fatalf("%q", got)
	}
}
