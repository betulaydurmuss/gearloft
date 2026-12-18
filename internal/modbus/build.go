package modbus

import (
	"encoding/binary"
	"slices"
)

func packBits(bs []bool) []byte {
	out := make([]byte, (len(bs)+7)/8)
	for i, b := range bs {
		if b {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return out
}

func appendRegs(b []byte, vs []uint16) []byte {
	for _, v := range vs {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

// Marshal writes a message for tests and the demo. request says which
// way it goes. Extra, when given, follows the fields Marshal knows, for
// the functions it only passes through.
func Marshal(m Message, request bool, extra ...byte) []byte {
	pdu := []byte{m.Func}
	u16 := func(v uint16) { pdu = binary.BigEndian.AppendUint16(pdu, v) }
	switch {
	case m.Exception:
		pdu = []byte{m.Func | 0x80, m.Code}
	case request:
		switch m.Func {
		case ReadCoils, ReadDiscrete, ReadHolding, ReadInput:
			u16(m.Addr)
			u16(m.Qty)
		case WriteCoil:
			u16(m.Addr)
			if len(m.Bits) > 0 && m.Bits[0] {
				u16(0xff00)
			} else {
				u16(0)
			}
		case WriteRegister:
			u16(m.Addr)
			u16(m.Values[0])
		case WriteCoils:
			u16(m.Addr)
			u16(uint16(len(m.Bits))) //nolint:gosec // test and demo sizes are small
			p := packBits(m.Bits)
			pdu = append(append(pdu, byte(len(p))), p...)
		case WriteRegisters:
			u16(m.Addr)
			u16(uint16(len(m.Values))) //nolint:gosec // test and demo sizes are small
			pdu = appendRegs(append(pdu, byte(2*len(m.Values))), m.Values)
		case MaskWriteRegister:
			u16(m.Addr)
			u16(m.AndMask)
			u16(m.OrMask)
		case ReadWriteRegisters:
			u16(m.ReadAddr)
			u16(m.ReadQty)
			u16(m.Addr)
			u16(uint16(len(m.Values))) //nolint:gosec // test and demo sizes are small
			pdu = appendRegs(append(pdu, byte(2*len(m.Values))), m.Values)
		case Diagnostics:
			u16(m.Sub)
		case Encapsulated:
			pdu = append(pdu, byte(m.Sub))
		}
	default:
		switch m.Func {
		case ReadCoils, ReadDiscrete:
			p := packBits(m.Bits)
			pdu = append(append(pdu, byte(len(p))), p...)
		case ReadHolding, ReadInput, ReadWriteRegisters:
			pdu = appendRegs(append(pdu, byte(2*len(m.Values))), m.Values)
		case WriteCoil:
			u16(m.Addr)
			if len(m.Bits) > 0 && m.Bits[0] {
				u16(0xff00)
			} else {
				u16(0)
			}
		case WriteRegister:
			u16(m.Addr)
			u16(m.Values[0])
		case WriteCoils, WriteRegisters:
			u16(m.Addr)
			u16(m.Qty)
		case MaskWriteRegister:
			u16(m.Addr)
			u16(m.AndMask)
			u16(m.OrMask)
		case Diagnostics:
			u16(m.Sub)
		case Encapsulated:
			pdu = append(pdu, byte(m.Sub))
			if m.Sub == 14 {
				ids := make([]uint8, 0, len(m.Objects))
				for id := range m.Objects {
					ids = append(ids, id)
				}
				slices.Sort(ids)
				pdu = append(pdu, 1, 0x81, 0, 0, byte(len(ids)))
				for _, id := range ids {
					pdu = append(append(pdu, id, byte(len(m.Objects[id]))), m.Objects[id]...)
				}
			}
		}
	}
	pdu = append(pdu, extra...)
	out := binary.BigEndian.AppendUint16(nil, m.TID)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(pdu)+1)) //nolint:gosec // messages are small
	out = append(out, m.Unit)
	return append(out, pdu...)
}
