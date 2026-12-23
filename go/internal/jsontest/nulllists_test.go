package jsontest

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestNullLists(t *testing.T) {
	type inner struct {
		Must []string          `json:"must"`
		Opt  []string          `json:"opt,omitempty"`
		Map  map[string]string `json:"map"`
		Raw  json.RawMessage   `json:"raw"`
	}
	type outer struct {
		Items []inner `json:"items"`
		One   *inner  `json:"one,omitempty"`
		inner
	}
	v := outer{Items: []inner{{}}, One: &inner{Must: []string{}, Map: map[string]string{}}}
	b, _ := json.Marshal(v)
	got := NullLists(v, b)
	slices.Sort(got)
	want := []string{"$.items[0].map", "$.items[0].must", "$.map", "$.must"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (%s)", got, want, b)
	}
}
