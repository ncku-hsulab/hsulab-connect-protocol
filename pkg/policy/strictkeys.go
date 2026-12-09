package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// checkExactKeys refuses any JSON object key that is not an exact, case-sensitive match of a JSON field name of the Go
// type it decodes into. encoding/json matches keys case-insensitively and with Unicode folding, so a key such as
// "revokedSignerſ" (with a long s) would decode as revokedSigners, and DisallowUnknownFields does not notice. The check
// walks the raw bytes against the type: through structs, pointers, slices, arrays and maps, at every depth. A type with
// its own UnmarshalJSON decides its own keys, so the walk stops there.
func checkExactKeys(raw []byte, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Implements(unmarshalerType) || reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := rawObject(raw)
		if !ok {
			return nil // not an object: the decoder reports it
		}
		fields := jsonFieldTypes(t)
		for key, val := range obj {
			ft, ok := fields[key]
			if !ok {
				return fmt.Errorf("unknown field %q (JSON keys must match a field name exactly)", key)
			}
			if err := checkExactKeys(val, ft); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		items, ok := rawItems(raw)
		if !ok {
			return nil
		}
		for _, item := range items {
			if err := checkExactKeys(item, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := rawObject(raw)
		if !ok {
			return nil
		}
		for _, val := range obj {
			if err := checkExactKeys(val, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

// rawObject splits a JSON object into its raw member values. It reports false when raw is not an object.
func rawObject(raw []byte) (map[string]json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false
	}
	return obj, true
}

// rawItems splits a JSON array into its raw items. It reports false when raw is not an array.
func rawItems(raw []byte) ([]json.RawMessage, bool) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	return items, true
}

// jsonFieldTypes maps each JSON name a struct accepts to the type of its field. Embedded structs without a JSON name
// contribute their own fields, as encoding/json promotes them.
func jsonFieldTypes(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			inner := f.Type
			for inner.Kind() == reflect.Pointer {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				for k, v := range jsonFieldTypes(inner) {
					out[k] = v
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
