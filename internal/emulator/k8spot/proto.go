package k8spot

import (
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// kubectl and client-go send typed objects as protobuf, so an API server that
// read only JSON would refuse "kubectl create deployment". This reads what
// they send into the same ordered object JSON gives, by a table of field
// numbers. It allocates from the bytes that are there and never from a length
// that is claimed.

//go:embed schema.txt
var schemaText string

type protoField struct {
	num    int
	name   string // "-": the fields belong to the parent
	typ    string
	repeat bool
	isMap  bool
}

var schema = parseSchema(schemaText)

func parseSchema(text string) map[string][]protoField {
	out := map[string][]protoField{}
	for _, line := range strings.Split(text, "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		fields := []protoField{}
		for _, spec := range f[1:] {
			num, rest, _ := strings.Cut(spec, "=")
			name, typ, _ := strings.Cut(rest, ":")
			p := protoField{name: name}
			p.num, _ = strconv.Atoi(num)
			typ, p.repeat = strings.CutPrefix(typ, "[]")
			p.typ, p.isMap = strings.CutPrefix(typ, "{}")
			fields = append(fields, p)
		}
		out[f[0]] = fields
	}
	return out
}

const protoMagic = "k8s\x00"

var errProto = errors.New("proto: illegal wireType or unexpected EOF")

// chunk is one field on the wire.
type chunk struct {
	num   int
	wire  int
	value uint64
	data  []byte
}

// chunks cuts a message into its fields.
func chunks(b []byte) ([]chunk, error) {
	var out []chunk
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29 {
			return nil, errProto
		}
		b = b[n:]
		c := chunk{num: int(tag >> 3), wire: int(tag & 7)}
		switch c.wire {
		case 0:
			if c.value, n = binary.Uvarint(b); n <= 0 {
				return nil, errProto
			}
			b = b[n:]
		case 1, 5:
			if n = 8; c.wire == 5 {
				n = 4
			}
			if len(b) < n {
				return nil, errProto
			}
			b = b[n:]
		case 2:
			size, n := binary.Uvarint(b)
			if n <= 0 || size > uint64(len(b)-n) {
				return nil, errProto
			}
			c.data, b = b[n:n+int(size)], b[n+int(size):]
		default:
			return nil, errProto
		}
		out = append(out, c)
	}
	return out, nil
}

// decodeProto reads the envelope Kubernetes wraps a message in, and the
// message. unread names the fields that were sent and are not in the table.
func decodeProto(b []byte) (o *object, unread []string, err error) {
	rest, ok := strings.CutPrefix(string(b), protoMagic)
	if !ok {
		return nil, nil, errors.New("provided data does not appear to be a protobuf message, expected prefix [107 56 115 0]")
	}
	envelope, err := chunks([]byte(rest))
	if err != nil {
		return nil, nil, err
	}
	var apiVersion, kind string
	var raw []byte
	for _, c := range envelope {
		switch c.num {
		case 1:
			meta, err := chunks(c.data)
			if err != nil {
				return nil, nil, err
			}
			for _, m := range meta {
				if m.num == 1 {
					apiVersion = string(m.data)
				} else if m.num == 2 {
					kind = string(m.data)
				}
			}
		case 2:
			raw = c.data
		}
	}
	name := kind
	if group, _, named := strings.Cut(apiVersion, "/"); named {
		group, _, _ = strings.Cut(group, ".")
		name = group + "." + kind
	}
	if schema[name] == nil {
		return nil, nil, fmt.Errorf("no kind %q is registered for version %q", kind, apiVersion)
	}
	d := &protoDecoder{}
	if o, err = d.message(name, raw, 0); err != nil {
		return nil, nil, err
	}
	o.setFirst("apiVersion", apiVersion)
	o.setFirst("kind", kind)
	return o, d.unread, nil
}

type protoDecoder struct{ unread []string }

func (d *protoDecoder) message(name string, b []byte, depth int) (*object, error) {
	if depth > maxDepth {
		return nil, errDepth
	}
	fields, err := chunks(b)
	if err != nil {
		return nil, err
	}
	table := schema[name]
	byNum := map[int][]chunk{}
	for _, c := range fields {
		if !slices.ContainsFunc(table, func(f protoField) bool { return f.num == c.num }) {
			// Every object carries an empty status and a creation time.
			if s := name + "." + strconv.Itoa(c.num); depth > 0 && s != "ObjectMeta.8" && len(d.unread) < 16 && !slices.Contains(d.unread, s) {
				d.unread = append(d.unread, s)
			}
			continue
		}
		byNum[c.num] = append(byNum[c.num], c)
	}
	o := &object{}
	for _, f := range table {
		got := byNum[f.num]
		if len(got) == 0 {
			continue
		}
		switch {
		case f.isMap:
			m := &object{}
			for _, c := range got {
				k, v, err := d.pair(f.typ, c, depth)
				if err != nil {
					return nil, err
				}
				m.fields = append(m.fields, field{k, v})
			}
			slices.SortFunc(m.fields, func(a, b field) int { return strings.Compare(a.key, b.key) })
			o.set(f.name, m)
		case f.repeat:
			list := []any{}
			for _, c := range got {
				v, err := d.value(f.typ, c, depth)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			o.set(f.name, list)
		default:
			v, err := d.value(f.typ, got[len(got)-1], depth)
			if err != nil {
				return nil, err
			}
			if inner, ok := v.(*object); ok && f.name == "-" {
				o.fields = append(o.fields, inner.fields...)
				continue
			}
			// The encoder writes zero values that JSON leaves out.
			if v == "" || v == false || v == json.Number("0") && f.name != "replicas" {
				continue
			}
			o.set(f.name, v)
		}
	}
	return o, nil
}

func (d *protoDecoder) pair(typ string, c chunk, depth int) (k string, v any, err error) {
	parts, err := chunks(c.data)
	if err != nil {
		return "", nil, err
	}
	v = ""
	for _, p := range parts {
		switch p.num {
		case 1:
			k = string(p.data)
		case 2:
			if v, err = d.value(typ, p, depth); err != nil {
				return "", nil, err
			}
		}
	}
	return k, v, nil
}

func (d *protoDecoder) value(typ string, c chunk, depth int) (any, error) {
	want := 2
	if typ == "?" || typ == "i" {
		want = 0
	}
	if c.wire != want {
		return nil, errProto
	}
	switch typ {
	case "s":
		return string(c.data), nil
	case "b":
		return base64.StdEncoding.EncodeToString(c.data), nil
	case "?":
		return c.value != 0, nil
	case "i":
		return json.Number(strconv.FormatInt(int64(c.value), 10)), nil
	case "q", "o":
		parts, err := chunks(c.data)
		if err != nil {
			return nil, err
		}
		text, isText, number := "", typ == "q", uint64(0)
		for _, p := range parts {
			switch {
			case typ == "q" && p.num == 1, typ == "o" && p.num == 3:
				text = string(p.data)
			case typ == "o" && p.num == 1:
				isText = p.value == 1
			case typ == "o" && p.num == 2:
				number = p.value
			}
		}
		if isText {
			return text, nil
		}
		return json.Number(strconv.FormatInt(int64(int32(number)), 10)), nil
	}
	return d.message(typ, c.data, depth+1)
}
