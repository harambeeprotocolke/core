package access

import (
	"encoding/binary"
	"math"
	"sort"
)

// cborEncode encodes a JSON-shaped value (nil, bool, float64, string,
// []byte, []any, map[string]any — exactly what encoding/json produces) as a
// CBOR item (RFC 8949). It is a server-side writer only: the minimal
// definite-length subset the URL pipeline's serialize~cbor@1.0 needs. Maps
// are emitted with sorted keys for deterministic output.
func cborEncode(v any) []byte {
	switch t := v.(type) {
	case nil:
		return []byte{0xf6}
	case bool:
		if t {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case string:
		return cborText(t)
	case []byte:
		return cborBytes(t)
	case []any:
		return cborArray(t)
	case map[string]any:
		return cborMap(t)
	case float64:
		return cborFloat(t)
	default:
		// Unreachable for JSON-decoded values; encode as null defensively.
		return []byte{0xf6}
	}
}

func cborHead(major byte, n uint64) []byte {
	out := []byte{major}
	switch {
	case n < 24:
		out[0] |= byte(n)
	case n < 1<<8:
		out = append(out, 0x18, byte(n))
	case n < 1<<16:
		out = append(out, 0x19)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	case n < 1<<32:
		out = append(out, 0x1a)
		out = binary.BigEndian.AppendUint32(out, uint32(n))
	default:
		out = append(out, 0x1b)
		out = binary.BigEndian.AppendUint64(out, n)
	}
	return out
}

func cborText(s string) []byte {
	out := cborHead(0x60, uint64(len(s)))
	return append(out, s...)
}

func cborBytes(b []byte) []byte {
	out := cborHead(0x40, uint64(len(b)))
	return append(out, b...)
}

func cborArray(a []any) []byte {
	out := cborHead(0x80, uint64(len(a)))
	for _, item := range a {
		out = append(out, cborEncode(item)...)
	}
	return out
}

func cborMap(m map[string]any) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := cborHead(0xa0, uint64(len(keys)))
	for _, k := range keys {
		out = append(out, cborText(k)...)
		out = append(out, cborEncode(m[k])...)
	}
	return out
}

func cborFloat(f float64) []byte {
	// Integral floats encode as integers (all numbers this encoder emits are
	// integral); non-integral doubles fall through to the IEEE-754 form.
	if f == math.Trunc(f) && !math.IsInf(f, 0) {
		if f >= 0 {
			return cborHead(0x00, uint64(f))
		}
		// major type 1: -1 - n
		return cborHead(0x20, uint64(-(f + 1)))
	}
	out := []byte{0xfb}
	out = binary.BigEndian.AppendUint64(out, math.Float64bits(f))
	return out
}
