package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A client that sends headers and then trickles (or stalls) its body is
// cut off after BodyReadTimeout instead of holding the connection forever.
func TestStalledRequestBodyIsCutOff(t *testing.T) {
	h := newHarness(t)
	h.api.BodyReadTimeout = 200 * time.Millisecond
	conn, err := net.Dial("tcp", h.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "POST /api/v1/pair HTTP/1.1\r\nHost: hub.example.com\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"code\":")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		_, err = conn.Read(make([]byte, 1))
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("the hub still waits for the body after %s", time.Since(start).Round(time.Millisecond))
	}
}

// Once the body has arrived the deadline is lifted: a handler that takes
// longer than BodyReadTimeout to answer isn't cancelled.
func TestBodyDeadlineLiftedAfterTheBody(t *testing.T) {
	s := &Server{BodyReadTimeout: 100 * time.Millisecond}
	srv := httptest.NewServer(s.bodyDeadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		select {
		case <-r.Context().Done():
			http.Error(w, "cancelled", http.StatusServiceUnavailable)
		case <-time.After(400 * time.Millisecond):
			io.WriteString(w, "done")
		}
	})))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "done" {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}
