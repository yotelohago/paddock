package platform

import (
	"context"
	"net"
	"strconv"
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

func TestNetworkFingerprintSeesNewDesktopServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	old := desktopPorts
	defer func() { desktopPorts = old }()
	desktopPorts = []struct {
		proto string
		port  int
	}{{"vnc", port}}
	before := NetworkFingerprint(context.Background())
	l, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skip("port taken meanwhile")
	}
	defer l.Close()
	if NetworkFingerprint(context.Background()) == before {
		t.Fatal("a new VNC server didn't change the fingerprint")
	}
}
