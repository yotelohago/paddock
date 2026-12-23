package svcstate

import (
	"encoding/json"
	"testing"

	"github.com/yotelohago/paddock/go/internal/jsontest"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A heartbeat with no interfaces (an agent that sends "interfaces": [] or
// leaves it out) still gives "interfaces": [] on the machine: clients refuse
// null for that required list.
func TestEmptyInterfacesAreNotNull(t *testing.T) {
	var tr Tracker
	tr.Update("M1", protocol.Heartbeat{Net: &protocol.NetCounters{}})
	s := tr.Get("M1")
	m := protocol.Machine{ID: "M1", Tags: []string{}, Net: s.Net}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if bad := jsontest.NullLists(m, b); len(bad) > 0 {
		t.Fatalf("null lists %v in %s", bad, b)
	}
}
