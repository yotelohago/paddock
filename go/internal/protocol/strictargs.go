package protocol

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// DecodeArgs decodes a signed command's args (a JSON object; empty or null
// means {}) into v, a pointer to a struct, exactly as the admin signed them.
// encoding/json alone matches keys case-insensitively ("Labels", "LABELS"
// or "labelſ" all fill "labels") and lets the last of two equal keys win,
// so one args object could carry two values: the one an app or the hub
// showed and another the agent acted on. Here every key must be spelled
// exactly as a field's json name, appear once, and be known, at every level
// decoded into a struct, with nothing after the object.
func DecodeArgs(raw json.RawMessage, v any) error {
	if t := bytes.TrimSpace(raw); len(t) == 0 || string(t) == "null" {
		raw = json.RawMessage("{}")
	}
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return errors.New("DecodeArgs needs a pointer")
	}
	if first := bytes.TrimSpace(raw)[0]; first != '{' {
		return errors.New("args must be a JSON object")
	}
	if err := checkExactKeys(raw, t.Elem(), "args"); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("args: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("args: unexpected data after the object")
	}
	return nil
}

var (
	jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// checkExactKeys walks raw alongside t: objects decoded into structs may
// only use the fields' exact names, and no object may repeat a key.
func checkExactKeys(raw json.RawMessage, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(jsonUnmarshaler) || reflect.PointerTo(t).Implements(textUnmarshaler) {
		return nil // decodes itself (time.Time…)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if trimmed[0] != '{' {
			return nil // a type error: encoding/json reports it
		}
		fields := jsonFields(t)
		return eachMember(trimmed, path, func(key string, val json.RawMessage) error {
			ft, ok := fields[key]
			if !ok {
				for name := range fields {
					if strings.EqualFold(name, key) {
						return fmt.Errorf("%s: unknown field %q (the field is %q, spelled exactly)", path, key, name)
					}
				}
				return fmt.Errorf("%s: unknown field %q", path, key)
			}
			return checkExactKeys(val, ft, path+"."+key)
		})
	case reflect.Map:
		if trimmed[0] != '{' {
			return nil
		}
		return eachMember(trimmed, path, func(key string, val json.RawMessage) error {
			return checkExactKeys(val, t.Elem(), path+"."+key)
		})
	case reflect.Slice, reflect.Array:
		if trimmed[0] != '[' || t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil // encoding/json reports it
		}
		for i, it := range items {
			if err := checkExactKeys(it, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// eachMember calls f for each member of a JSON object, refusing a key seen
// before.
func eachMember(obj []byte, path string, f func(key string, val json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(obj))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return fmt.Errorf("%s: not a JSON object", path)
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		key, _ := t.(string)
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		if seen[key] {
			return fmt.Errorf("%s: %q is given twice", path, key)
		}
		seen[key] = true
		if err := f(key, val); err != nil {
			return err
		}
	}
	return nil
}

// jsonFields: a struct's fields by their exact json names (embedded
// structs' fields promoted, as encoding/json does).
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				for k, v := range jsonFields(ft) {
					if _, dup := out[k]; !dup {
						out[k] = v
					}
				}
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
