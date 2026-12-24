package k8spot

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// object is a JSON object that keeps its fields in order. The API server
// encodes Go structs, so its fields come in declaration order; a Go map would
// answer them alphabetically, which no API server does.
//
// Values are *object, []any, string, json.Number, bool, int or nil.
type object struct{ fields []field }

type field struct {
	key string
	val any
}

// maxDepth is how deeply a client's JSON may nest.
const maxDepth = 64

var errDepth = errors.New("exceeded max depth")

func (o *object) get(key string) any {
	if o != nil {
		for _, f := range o.fields {
			if f.key == key {
				return f.val
			}
		}
	}
	return nil
}

func (o *object) has(key string) bool {
	for _, f := range o.fields {
		if f.key == key {
			return true
		}
	}
	return false
}

// at follows keys through nested objects.
func (o *object) at(keys ...string) *object {
	for _, k := range keys {
		o, _ = o.get(k).(*object)
	}
	return o
}

func (o *object) str(key string) string    { s, _ := o.get(key).(string); return s }
func (o *object) flag(key string) bool     { b, _ := o.get(key).(bool); return b }
func (o *object) list(key string) []any    { l, _ := o.get(key).([]any); return l }
func (o *object) keys() []string           { return pluck(o, func(f field) string { return f.key }) }
func (o *object) set(k string, v any)      { o.put(k, v, false) }
func (o *object) setFirst(k string, v any) { o.put(k, v, true) }

func pluck(o *object, f func(field) string) []string {
	if o == nil {
		return nil
	}
	out := make([]string, 0, len(o.fields))
	for _, x := range o.fields {
		out = append(out, f(x))
	}
	return out
}

// put replaces a field where it stands, or adds it at one end.
func (o *object) put(key string, val any, first bool) {
	for i := range o.fields {
		if o.fields[i].key == key {
			o.fields[i].val = val
			return
		}
	}
	if first {
		o.fields = append([]field{{key, val}}, o.fields...)
		return
	}
	o.fields = append(o.fields, field{key, val})
}

func (o *object) del(key string) {
	for i := range o.fields {
		if o.fields[i].key == key {
			o.fields = append(o.fields[:i:i], o.fields[i+1:]...)
			return
		}
	}
}

func clone(v any) any {
	switch v := v.(type) {
	case *object:
		return v.clone()
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = clone(v[i])
		}
		return out
	}
	return v
}

func (o *object) clone() *object {
	if o == nil {
		return nil
	}
	c := &object{fields: make([]field, len(o.fields))}
	for i, f := range o.fields {
		c.fields[i] = field{f.key, clone(f.val)}
	}
	return c
}

// MarshalJSON writes the fields in order.
func (o *object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range o.fields {
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(f.key)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(f.val)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// decode reads one JSON object and nothing after it.
func decode(b []byte) (*object, error) {
	v, err := decodeAny(b)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*object)
	if !ok {
		return nil, errors.New("json: cannot unmarshal into Go value of type map")
	}
	return o, nil
}

// decodeAny reads one JSON value and nothing after it.
func decodeAny(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := decodeValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid character after top-level value")
	}
	return v, nil
}

func decodeValue(d *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errDepth
	}
	t, err := d.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	if delim == '[' {
		list := []any{}
		for d.More() {
			v, err := decodeValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := d.Token()
		return list, err
	}
	o := &object{}
	at := map[string]int{} // so that many fields stay linear
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, err
		}
		key, _ := k.(string)
		v, err := decodeValue(d, depth+1)
		if err != nil {
			return nil, err
		}
		if i, dup := at[key]; dup {
			o.fields[i].val = v
			continue
		}
		at[key] = len(o.fields)
		o.fields = append(o.fields, field{key, v})
	}
	_, err = d.Token()
	return o, err
}

// merge applies a JSON merge patch (RFC 7386).
func merge(into, patch *object) {
	for _, f := range patch.fields {
		if f.val == nil {
			into.del(f.key)
			continue
		}
		p, isObj := f.val.(*object)
		cur, hasObj := into.get(f.key).(*object)
		switch {
		case isObj && hasObj:
			merge(cur, p)
		case isObj:
			fresh := &object{}
			merge(fresh, p)
			into.set(f.key, fresh)
		default:
			into.set(f.key, clone(f.val))
		}
	}
}
