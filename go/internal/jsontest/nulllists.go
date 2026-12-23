// Package jsontest checks the hub's JSON against what clients decode.
package jsontest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
)

// NullLists returns the JSON paths in raw (the encoding of a value of v's
// type) where a slice or map field without omitempty is null. Clients
// decode those fields as required lists or objects and refuse null, so the
// hub must always send [] or {}.
func NullLists(v any, raw []byte) []string {
	var out []string
	nullLists(reflect.TypeOf(v), json.RawMessage(raw), "$", &out)
	return out
}

func nullLists(t reflect.Type, raw json.RawMessage, path string, out *[]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return // []byte is a base64 string
		}
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return
		}
		for i, it := range items {
			nullLists(t.Elem(), it, path+"["+strconv.Itoa(i)+"]", out)
		}
	case reflect.Map:
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			return
		}
		for k, it := range m {
			nullLists(t.Elem(), it, path+"."+k, out)
		}
	case reflect.Struct:
		if t == reflect.TypeOf(json.RawMessage{}) {
			return
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			return
		}
		structNullLists(t, m, path, out)
	}
}

func structNullLists(t reflect.Type, m map[string]json.RawMessage, path string, out *[]string) {
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() && !f.Anonymous {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				structNullLists(ft, m, path, out)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		raw, ok := m[name]
		if !ok {
			continue
		}
		ft := f.Type
		omit := strings.Contains(","+opts+",", ",omitempty,") || strings.Contains(","+opts+",", ",omitzero,")
		if (ft.Kind() == reflect.Slice && ft.Elem().Kind() != reflect.Uint8 || ft.Kind() == reflect.Map) && !omit &&
			string(bytes.TrimSpace(raw)) == "null" {
			*out = append(*out, path+"."+name)
			continue
		}
		nullLists(ft, raw, path+"."+name, out)
	}
}
