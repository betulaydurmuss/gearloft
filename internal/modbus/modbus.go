// Package modbus reads Modbus TCP: the MBAP header that frames each
// message on the stream and the function codes inside, requests and
// responses, exceptions included.
package modbus

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Function codes.
const (
	ReadCoils          = 1
	ReadDiscrete       = 2
	ReadHolding        = 3
	ReadInput          = 4
	WriteCoil          = 5
	WriteRegister      = 6
	ReadException      = 7
	Diagnostics        = 8
	CommEventCounter   = 11
	CommEventLog       = 12
	WriteCoils         = 15
	WriteRegisters     = 16
	ReportServerID     = 17
	ReadFileRecord     = 20
	WriteFileRecord    = 21
	MaskWriteRegister  = 22
	ReadWriteRegisters = 23
	ReadFIFO           = 24
	Encapsulated       = 43
)

// Tables of the data model.
const (
	Coils    = "coils"
	Discrete = "discrete inputs"
	Holding  = "holding registers"
	Input    = "input registers"
)

// Diagnostics sub-functions that change how a device behaves.
const (
	DiagRestart    = 0x01
	DiagListenOnly = 0x04
)

const (
	// HeaderLen is the MBAP header with the unit identifier.
	HeaderLen = 7
	// MaxADU is the largest Modbus TCP message.
	MaxADU = 260
)

var (
	// ErrShort means more bytes are needed.
	ErrShort = errors.New("modbus: short message")
	// ErrMalformed means the bytes cannot be Modbus TCP.
	ErrMalformed = errors.New("modbus: malformed message")
)

// Message is one Modbus TCP request or response.
type Message struct {
	TID  uint16 `json:"tid"`
	Unit uint8  `json:"unit"`
	Func uint8  `json:"func"`
	// Exception is set on a response that refuses the request; Code is
	// then the exception code.
	Exception bool  `json:"exception,omitempty"`
	Code      uint8 `json:"code,omitempty"`
	// Addr and Qty are the first address and the count of what is read
	// or written. For function 23 they are the write half; ReadAddr and
	// ReadQty are the read half.
	Addr     uint16 `json:"addr"`
	Qty      uint16 `json:"qty"`
	ReadAddr uint16 `json:"readAddr,omitempty"`
	ReadQty  uint16 `json:"readQty,omitempty"`
	// Values are registers written or read; Bits are coils.
	Values []uint16 `json:"values,omitempty"`
	Bits   []bool   `json:"bits,omitempty"`
	// Sub is the diagnostics sub-function, or the MEI type of function 43.
	Sub uint16 `json:"sub,omitempty"`
	// AndMask and OrMask belong to function 22.
	AndMask uint16 `json:"andMask,omitempty"`
	OrMask  uint16 `json:"orMask,omitempty"`
	// Objects are the device identification objects of a 43/14 response.
	Objects map[uint8]string `json:"objects,omitempty"`
	// Size is the length of the whole message on the wire.
	Size int `json:"size"`
}

// Len returns the length of the message at the start of b, header
// included, once the header is there.
func Len(b []byte) (int, error) {
	if len(b) < HeaderLen {
		return 0, ErrShort
	}
	if binary.BigEndian.Uint16(b[2:]) != 0 {
		return 0, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n < 2 || n > MaxADU-6 {
		return 0, ErrMalformed
	}
	return 6 + n, nil
}

// Looks reports whether b starts like a Modbus TCP request: protocol
// zero, a sane length and a known public function code.
func Looks(b []byte) bool {
	if len(b) < HeaderLen+1 {
		return false
	}
	n, err := Len(b)
	if err != nil {
		return false
	}
	f := b[7]
	return n >= 8 && f > 0 && f < 0x80 && FuncName(f) != fmt.Sprintf("function %d", f)
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() uint8 {
	v := r.take(1)
	if v == nil {
		return 0
	}
	return v[0]
}

func (r *reader) u16() uint16 {
	v := r.take(2)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *reader) regs(n int) []uint16 {
	v := r.take(2 * n)
	out := make([]uint16, 0, len(v)/2)
	for i := 0; i+1 < len(v); i += 2 {
		out = append(out, binary.BigEndian.Uint16(v[i:]))
	}
	return out
}

func bits(b []byte, n int) []bool {
	out := make([]bool, 0, n)
	for i := 0; i < n && i/8 < len(b); i++ {
		out = append(out, b[i/8]&(1<<(i%8)) != 0)
	}
	return out
}

// Parse reads the message at the start of b. request says which way it
// went: the same function code means different fields each way. It
// returns the message and its length.
func Parse(b []byte, request bool) (Message, int, error) {
	n, err := Len(b)
	if err != nil {
		return Message{}, 0, err
	}
	if len(b) < n {
		return Message{}, 0, ErrShort
	}
	m := Message{TID: binary.BigEndian.Uint16(b), Unit: b[6], Size: n}
	r := &reader{b: b[HeaderLen:n]}
	f := r.u8()
	if f&0x80 != 0 {
		if request {
			return Message{}, 0, ErrMalformed
		}
		m.Func, m.Exception, m.Code = f&0x7f, true, r.u8()
	} else {
		m.Func = f
		if request {
			m.request(r)
		} else {
			m.response(r)
		}
	}
	if r.bad || f == 0 {
		return Message{}, 0, ErrMalformed
	}
	return m, n, nil
}

func (m *Message) request(r *reader) {
	switch m.Func {
	case ReadCoils, ReadDiscrete, ReadHolding, ReadInput:
		m.Addr, m.Qty = r.u16(), r.u16()
		if m.Qty == 0 {
			r.bad = true
		}
	case WriteCoil:
		m.Addr = r.u16()
		v := r.u16()
		if v != 0xff00 && v != 0 {
			r.bad = true
		}
		m.Qty, m.Bits = 1, []bool{v == 0xff00}
	case WriteRegister:
		m.Addr, m.Qty = r.u16(), 1
		m.Values = []uint16{r.u16()}
	case WriteCoils:
		m.Addr, m.Qty = r.u16(), r.u16()
		bc := int(r.u8())
		if bc != (int(m.Qty)+7)/8 {
			r.bad = true
		}
		m.Bits = bits(r.take(bc), int(m.Qty))
	case WriteRegisters:
		m.Addr, m.Qty = r.u16(), r.u16()
		bc := int(r.u8())
		if bc != 2*int(m.Qty) {
			r.bad = true
		}
		m.Values = r.regs(int(m.Qty))
	case MaskWriteRegister:
		m.Addr, m.Qty = r.u16(), 1
		m.AndMask, m.OrMask = r.u16(), r.u16()
	case ReadWriteRegisters:
		m.ReadAddr, m.ReadQty = r.u16(), r.u16()
		m.Addr, m.Qty = r.u16(), r.u16()
		bc := int(r.u8())
		if bc != 2*int(m.Qty) {
			r.bad = true
		}
		m.Values = r.regs(int(m.Qty))
	case Diagnostics:
		m.Sub = r.u16()
		r.take(len(r.b))
	case Encapsulated:
		m.Sub = uint16(r.u8())
		r.take(len(r.b))
	default:
		r.take(len(r.b))
	}
}

func (m *Message) response(r *reader) {
	switch m.Func {
	case ReadCoils, ReadDiscrete:
		bc := int(r.u8())
		m.Bits = bits(r.take(bc), bc*8)
	case ReadHolding, ReadInput, ReadWriteRegisters:
		bc := int(r.u8())
		if bc%2 != 0 {
			r.bad = true
		}
		m.Values = r.regs(bc / 2)
	case WriteCoil:
		m.Addr = r.u16()
		m.Qty, m.Bits = 1, []bool{r.u16() == 0xff00}
	case WriteRegister:
		m.Addr, m.Qty = r.u16(), 1
		m.Values = []uint16{r.u16()}
	case WriteCoils, WriteRegisters:
		m.Addr, m.Qty = r.u16(), r.u16()
	case MaskWriteRegister:
		m.Addr, m.Qty = r.u16(), 1
		m.AndMask, m.OrMask = r.u16(), r.u16()
	case Diagnostics:
		m.Sub = r.u16()
		r.take(len(r.b))
	case Encapsulated:
		m.Sub = uint16(r.u8())
		if m.Sub == 14 {
			m.deviceID(r)
		} else {
			r.take(len(r.b))
		}
	default:
		r.take(len(r.b))
	}
}

// deviceID reads the objects of a Read Device Identification response.
func (m *Message) deviceID(r *reader) {
	r.take(4) // read code, conformity, more follows, next object
	n := int(r.u8())
	m.Objects = map[uint8]string{}
	for i := 0; i < n && !r.bad; i++ {
		id := r.u8()
		m.Objects[id] = string(r.take(int(r.u8())))
	}
}

// Writes reports whether a request changes the device's data.
func Writes(f uint8) bool {
	switch f {
	case WriteCoil, WriteRegister, WriteCoils, WriteRegisters, MaskWriteRegister, ReadWriteRegisters, WriteFileRecord:
		return true
	}
	return false
}

// Table names the table a function reads or writes, or "" for none.
func Table(f uint8) string {
	switch f {
	case ReadCoils, WriteCoil, WriteCoils:
		return Coils
	case ReadDiscrete:
		return Discrete
	case ReadHolding, WriteRegister, WriteRegisters, MaskWriteRegister, ReadWriteRegisters:
		return Holding
	case ReadInput:
		return Input
	}
	return ""
}

var funcNames = map[uint8]string{
	ReadCoils: "read coils", ReadDiscrete: "read discrete inputs", ReadHolding: "read holding registers",
	ReadInput: "read input registers", WriteCoil: "write single coil", WriteRegister: "write single register",
	ReadException: "read exception status", Diagnostics: "diagnostics", CommEventCounter: "get comm event counter",
	CommEventLog: "get comm event log", WriteCoils: "write multiple coils", WriteRegisters: "write multiple registers",
	ReportServerID: "report server id", ReadFileRecord: "read file record", WriteFileRecord: "write file record",
	MaskWriteRegister: "mask write register", ReadWriteRegisters: "read/write multiple registers", ReadFIFO: "read FIFO queue",
	Encapsulated: "encapsulated interface",
}

// FuncName names a function code.
func FuncName(f uint8) string {
	if n, ok := funcNames[f]; ok {
		return n
	}
	return fmt.Sprintf("function %d", f)
}

var exceptionNames = map[uint8]string{
	1: "illegal function", 2: "illegal data address", 3: "illegal data value", 4: "server device failure",
	5: "acknowledge", 6: "server device busy", 8: "memory parity error", 10: "gateway path unavailable",
	11: "gateway target failed to respond",
}

// ExceptionName names an exception code.
func ExceptionName(c uint8) string {
	if n, ok := exceptionNames[c]; ok {
		return n
	}
	return fmt.Sprintf("exception %d", c)
}

var diagNames = map[uint16]string{
	0: "return query data", DiagRestart: "restart communications", 2: "return diagnostic register",
	3: "change ASCII delimiter", DiagListenOnly: "force listen only mode", 10: "clear counters",
}

// DiagName names a diagnostics sub-function.
func DiagName(sub uint16) string {
	if n, ok := diagNames[sub]; ok {
		return n
	}
	return fmt.Sprintf("sub-function %d", sub)
}

// ObjectName names a device identification object.
func ObjectName(id uint8) string {
	switch id {
	case 0:
		return "vendor"
	case 1:
		return "product code"
	case 2:
		return "revision"
	case 3:
		return "vendor URL"
	case 4:
		return "product name"
	case 5:
		return "model"
	}
	return fmt.Sprintf("object %d", id)
}
