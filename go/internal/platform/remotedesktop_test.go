package platform

import (
	"context"
	"net"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestDetectRemoteDesktop(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	old := desktopPorts
	defer func() { desktopPorts = old }()
	desktopPorts = []struct {
		proto string
		port  int
	}{{"vnc", port}, {"rdp", 1}}
	got := detectRemoteDesktop(context.Background(), []protocol.RemoteDesktop{{Protocol: "rdp", Port: 3390}})
	if len(got) != 2 || got[0] != (protocol.RemoteDesktop{Protocol: "rdp", Port: 3390}) || got[1] != (protocol.RemoteDesktop{Protocol: "vnc", Port: port}) {
		t.Fatalf("%+v", got)
	}
}
