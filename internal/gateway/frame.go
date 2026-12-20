package gateway

import (
	"errors"
	"math"

	"google.golang.org/protobuf/encoding/protowire"
)

type header struct{ key, value string }

type frame struct {
	seq, log                      uint64
	service, method               int32
	headers                       []header
	encoding, payloadType, logNew string
	payload                       []byte
}

func (f frame) get(key string) string {
	for _, h := range f.headers {
		if h.key == key {
			return h.value
		}
	}
	return ""
}

func (f frame) duplicateHeaders() bool {
	seen := make(map[string]bool, len(f.headers))
	for _, h := range f.headers {
		if seen[h.key] || h.key == "" {
			return true
		}
		seen[h.key] = true
	}
	return false
}

var errFrame = errors.New("invalid pbbp2 frame")

func decodeFrame(data []byte) (frame, error) {
	var f frame
	var required uint8
	var optional uint16
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 {
			return f, errFrame
		}
		data = data[n:]
		switch {
		case field >= 1 && field <= 4:
			if kind != protowire.VarintType || required&(1<<field) != 0 {
				return f, errFrame
			}
			required |= 1 << field
			num, n := protowire.ConsumeVarint(data)
			if n < 0 || (field == 3 || field == 4) && num > math.MaxInt32 {
				return f, errFrame
			}
			data = data[n:]
			switch field {
			case 1:
				f.seq = num
			case 2:
				f.log = num
			case 3:
				f.service = int32(num)
			case 4:
				f.method = int32(num)
			}
		case field >= 5 && field <= 9:
			if kind != protowire.BytesType || field != 5 && optional&(1<<field) != 0 {
				return f, errFrame
			}
			optional |= 1 << field
			value, n := protowire.ConsumeBytes(data)
			if n < 0 {
				return f, errFrame
			}
			data = data[n:]
			switch field {
			case 5:
				if len(f.headers) >= 128 {
					return f, errFrame
				}
				h, err := decodeHeader(value)
				if err != nil {
					return f, err
				}
				f.headers = append(f.headers, h)
			case 6:
				f.encoding = string(value)
			case 7:
				f.payloadType = string(value)
			case 8:
				f.payload = value
			case 9:
				f.logNew = string(value)
			}
		default:
			n := protowire.ConsumeFieldValue(field, kind, data)
			if n < 0 {
				return f, errFrame
			}
			data = data[n:]
		}
	}
	if required != 30 || f.duplicateHeaders() {
		return f, errFrame
	}
	return f, nil
}

func decodeHeader(data []byte) (header, error) {
	var h header
	var parts uint8
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 || (field != 1 && field != 2) || kind != protowire.BytesType || parts&(1<<field) != 0 {
			return h, errFrame
		}
		parts |= 1 << field
		value, m := protowire.ConsumeBytes(data[n:])
		if m < 0 {
			return h, errFrame
		}
		if field == 1 {
			h.key = string(value)
		} else {
			h.value = string(value)
		}
		data = data[n+m:]
	}
	if parts != 6 {
		return h, errFrame
	}
	return h, nil
}

func matchesResponseID(sent, received uint64) bool {
	if sent == received {
		return true
	}
	// The Node SDK can decode uint64 into a JavaScript number and lose
	// precision. protobufjs encodes 2^64 as two zero 32-bit words.
	rounded := float64(sent)
	if rounded == 1<<64 {
		return received == 0
	}
	return received == uint64(rounded)
}

// Restore the original IDs in a validated ACK while preserving the other wire fields.
func restoreResponseIDs(wire []byte, original, response frame) []byte {
	if original.seq == response.seq && original.log == response.log {
		return wire
	}
	restored := make([]byte, 0, len(wire))
	for len(wire) > 0 {
		field, kind, tagSize := protowire.ConsumeTag(wire)
		size := tagSize + protowire.ConsumeFieldValue(field, kind, wire[tagSize:])
		switch {
		case field == 1 && original.seq != response.seq:
			restored = protowire.AppendVarint(append(restored, wire[:tagSize]...), original.seq)
		case field == 2 && original.log != response.log:
			restored = protowire.AppendVarint(append(restored, wire[:tagSize]...), original.log)
		default:
			restored = append(restored, wire[:size]...)
		}
		wire = wire[size:]
	}
	return restored
}

// Replace the protobuf payload in an already validated event frame without
// changing its transport headers, IDs, or protobuf extensions.
func replaceFramePayload(wire, payload []byte) []byte {
	for start := 0; start < len(wire); {
		field, kind, tagSize := protowire.ConsumeTag(wire[start:])
		value := start + tagSize
		end := value + protowire.ConsumeFieldValue(field, kind, wire[value:])
		if field == 8 {
			out := make([]byte, 0, len(wire)-(end-value)+protowire.SizeBytes(len(payload)))
			out = protowire.AppendBytes(append(out, wire[:value]...), payload)
			return append(out, wire[end:]...)
		}
		start = end
	}
	return nil
}

func (f frame) bytes() []byte {
	var data []byte
	for i, value := range []uint64{f.seq, f.log, uint64(int64(f.service)), uint64(int64(f.method))} {
		data = protowire.AppendVarint(protowire.AppendTag(data, protowire.Number(i+1), protowire.VarintType), value)
	}
	for _, h := range f.headers {
		value := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), h.key)
		value = protowire.AppendString(protowire.AppendTag(value, 2, protowire.BytesType), h.value)
		data = protowire.AppendBytes(protowire.AppendTag(data, 5, protowire.BytesType), value)
	}
	for i, value := range [][]byte{[]byte(f.encoding), []byte(f.payloadType), f.payload, []byte(f.logNew)} {
		if len(value) > 0 {
			data = protowire.AppendBytes(protowire.AppendTag(data, protowire.Number(6+i), protowire.BytesType), value)
		}
	}
	return data
}
