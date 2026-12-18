package modbus

import (
	"errors"
	"slices"
	"testing"
)

func roundTrip(t *testing.T, m Message, request bool) Message {
	t.Helper()
	b := Marshal(m, request)
	got, n, err := Parse(b, request)
	if err != nil || n != len(b) || got.Size != len(b) || got.TID != m.TID || got.Unit != m.Unit || got.Func != m.Func {
		t.Fatalf("%s request=%v: %v %d/%d %+v", FuncName(m.Func), request, err, n, len(b), got)
	}
	return got
}

func TestReads(t *testing.T) {
	for _, f := range []uint8{ReadCoils, ReadDiscrete, ReadHolding, ReadInput} {
		q := roundTrip(t, Message{TID: 7, Unit: 1, Func: f, Addr: 100, Qty: 10}, true)
		if q.Addr != 100 || q.Qty != 10 {
			t.Fatalf("%+v", q)
		}
	}
	regs := roundTrip(t, Message{TID: 7, Unit: 1, Func: ReadHolding, Values: []uint16{1, 2, 0xffff}}, false)
	if !slices.Equal(regs.Values, []uint16{1, 2, 0xffff}) {
		t.Fatalf("%+v", regs)
	}
	coils := roundTrip(t, Message{TID: 8, Unit: 1, Func: ReadCoils, Bits: []bool{true, false, true}}, false)
	if len(coils.Bits) != 8 || !coils.Bits[0] || coils.Bits[1] || !coils.Bits[2] {
		t.Fatalf("%+v", coils)
	}
}

func TestWrites(t *testing.T) {
	c := roundTrip(t, Message{TID: 1, Unit: 2, Func: WriteCoil, Addr: 5, Bits: []bool{true}}, true)
	if c.Addr != 5 || c.Qty != 1 || !c.Bits[0] {
		t.Fatalf("%+v", c)
	}
	off := roundTrip(t, Message{TID: 1, Unit: 2, Func: WriteCoil, Addr: 5, Bits: []bool{false}}, false)
	if off.Bits[0] {
		t.Fatalf("%+v", off)
	}
	r := roundTrip(t, Message{TID: 2, Unit: 2, Func: WriteRegister, Addr: 40, Values: []uint16{1200}}, true)
	if r.Addr != 40 || r.Values[0] != 1200 {
		t.Fatalf("%+v", r)
	}
	roundTrip(t, Message{TID: 2, Unit: 2, Func: WriteRegister, Addr: 40, Values: []uint16{1200}}, false)
	cs := roundTrip(t, Message{TID: 3, Unit: 2, Func: WriteCoils, Addr: 0, Bits: []bool{true, true, false, true, false, false, false, false, true}}, true)
	if cs.Qty != 9 || len(cs.Bits) != 9 || !cs.Bits[8] || cs.Bits[2] {
		t.Fatalf("%+v", cs)
	}
	rs := roundTrip(t, Message{TID: 4, Unit: 2, Func: WriteRegisters, Addr: 10, Values: []uint16{1, 2, 3}}, true)
	if rs.Qty != 3 || !slices.Equal(rs.Values, []uint16{1, 2, 3}) {
		t.Fatalf("%+v", rs)
	}
	ack := roundTrip(t, Message{TID: 4, Unit: 2, Func: WriteRegisters, Addr: 10, Qty: 3}, false)
	if ack.Addr != 10 || ack.Qty != 3 {
		t.Fatalf("%+v", ack)
	}
	roundTrip(t, Message{TID: 4, Unit: 2, Func: WriteCoils, Addr: 10, Qty: 3}, false)
	mask := roundTrip(t, Message{TID: 5, Unit: 2, Func: MaskWriteRegister, Addr: 4, AndMask: 0xf2, OrMask: 0x25}, true)
	if mask.AndMask != 0xf2 || mask.OrMask != 0x25 {
		t.Fatalf("%+v", mask)
	}
	roundTrip(t, Message{TID: 5, Unit: 2, Func: MaskWriteRegister, Addr: 4, AndMask: 0xf2, OrMask: 0x25}, false)
	rw := roundTrip(t, Message{TID: 6, Unit: 2, Func: ReadWriteRegisters, ReadAddr: 3, ReadQty: 6, Addr: 14, Values: []uint16{0xff, 0xee}}, true)
	if rw.ReadAddr != 3 || rw.ReadQty != 6 || rw.Addr != 14 || rw.Qty != 2 {
		t.Fatalf("%+v", rw)
	}
	roundTrip(t, Message{TID: 6, Unit: 2, Func: ReadWriteRegisters, Values: []uint16{1, 2}}, false)
	for _, f := range []uint8{WriteCoil, WriteRegister, WriteCoils, WriteRegisters, MaskWriteRegister, ReadWriteRegisters, WriteFileRecord} {
		if !Writes(f) {
			t.Fatal(f)
		}
	}
	if Writes(ReadHolding) || Writes(Diagnostics) {
		t.Fatal("reads do not write")
	}
}

func TestOtherFunctions(t *testing.T) {
	d := roundTrip(t, Message{TID: 9, Unit: 1, Func: Diagnostics, Sub: DiagListenOnly}, true)
	if d.Sub != DiagListenOnly {
		t.Fatalf("%+v", d)
	}
	roundTrip(t, Message{TID: 9, Unit: 1, Func: Diagnostics, Sub: DiagRestart}, false)
	id := roundTrip(t, Message{TID: 10, Unit: 1, Func: Encapsulated, Sub: 14}, true)
	if id.Sub != 14 {
		t.Fatalf("%+v", id)
	}
	resp := roundTrip(t, Message{TID: 10, Unit: 1, Func: Encapsulated, Sub: 14, Objects: map[uint8]string{0: "Example Controls", 1: "EC-200", 2: "v2.1"}}, false)
	if resp.Objects[0] != "Example Controls" || resp.Objects[2] != "v2.1" || len(resp.Objects) != 3 {
		t.Fatalf("%+v", resp)
	}
	other := roundTrip(t, Message{TID: 10, Unit: 1, Func: Encapsulated, Sub: 13}, false)
	if other.Objects != nil {
		t.Fatalf("%+v", other)
	}
	for _, f := range []uint8{ReportServerID, CommEventCounter, 65} {
		roundTrip(t, Message{TID: 11, Unit: 1, Func: f}, true)
		b := Marshal(Message{TID: 11, Unit: 1, Func: f}, false, 1, 2, 3)
		if m, _, err := Parse(b, false); err != nil || m.Func != f {
			t.Fatal(err)
		}
	}
	ex := roundTrip(t, Message{TID: 12, Unit: 1, Func: ReadHolding, Exception: true, Code: 2}, false)
	if !ex.Exception || ex.Code != 2 {
		t.Fatalf("%+v", ex)
	}
}

func TestStream(t *testing.T) {
	a := Marshal(Message{TID: 1, Unit: 1, Func: ReadHolding, Addr: 0, Qty: 2}, true)
	b := Marshal(Message{TID: 2, Unit: 1, Func: WriteRegister, Addr: 1, Values: []uint16{5}}, true)
	buf := append(append([]byte{}, a...), b...)
	m1, n1, err := Parse(buf, true)
	if err != nil || n1 != len(a) || m1.TID != 1 {
		t.Fatal(err)
	}
	m2, n2, err := Parse(buf[n1:], true)
	if err != nil || n2 != len(b) || m2.TID != 2 {
		t.Fatal(err)
	}
	if n, err := Len(buf); err != nil || n != len(a) {
		t.Fatal(n, err)
	}
	if !Looks(a) || Looks(a[:7]) || Looks([]byte("GET / HTTP/1.1\r\nHost: x\r\n")) {
		t.Fatal("Looks")
	}
	odd := Marshal(Message{TID: 1, Unit: 1, Func: 99}, true)
	if Looks(odd) {
		t.Fatal("unknown function looks like Modbus")
	}
}

func TestMalformed(t *testing.T) {
	ok := Marshal(Message{TID: 1, Unit: 1, Func: ReadHolding, Addr: 0, Qty: 2}, true)
	cases := map[string]struct {
		b       []byte
		request bool
		want    error
	}{
		"empty":          {nil, true, ErrShort},
		"header only":    {ok[:6], true, ErrShort},
		"cut":            {ok[:len(ok)-1], true, ErrShort},
		"protocol":       {[]byte{0, 1, 0, 1, 0, 6, 1, 3, 0, 0, 0, 1}, true, ErrMalformed},
		"length small":   {[]byte{0, 1, 0, 0, 0, 1, 1}, true, ErrMalformed},
		"length large":   {[]byte{0, 1, 0, 0, 1, 0, 1, 3}, true, ErrMalformed},
		"zero quantity":  {Marshal(Message{TID: 1, Unit: 1, Func: ReadHolding, Addr: 0, Qty: 0}, true), true, ErrMalformed},
		"coil value":     {[]byte{0, 1, 0, 0, 0, 6, 1, 5, 0, 1, 0x12, 0x34}, true, ErrMalformed},
		"coil count":     {[]byte{0, 1, 0, 0, 0, 8, 1, 15, 0, 0, 0, 9, 1, 0xff}, true, ErrMalformed},
		"register count": {[]byte{0, 1, 0, 0, 0, 9, 1, 16, 0, 0, 0, 2, 2, 0, 1}, true, ErrMalformed},
		"rw count":       {[]byte{0, 1, 0, 0, 0, 12, 1, 23, 0, 0, 0, 1, 0, 0, 0, 1, 4, 0, 1}, true, ErrMalformed},
		"odd bytes":      {[]byte{0, 1, 0, 0, 0, 4, 1, 3, 1, 0}, false, ErrMalformed},
		"short body":     {[]byte{0, 1, 0, 0, 0, 3, 1, 3, 0}, true, ErrMalformed},
		"exception req":  {[]byte{0, 1, 0, 0, 0, 3, 1, 0x83, 2}, true, ErrMalformed},
		"function zero":  {[]byte{0, 1, 0, 0, 0, 2, 1, 0}, true, ErrMalformed},
		"device id cut":  {[]byte{0, 1, 0, 0, 0, 10, 1, 43, 14, 1, 0x81, 0, 0, 1, 0, 5}, false, ErrMalformed},
	}
	for name, c := range cases {
		if _, _, err := Parse(c.b, c.request); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNames(t *testing.T) {
	if FuncName(ReadHolding) != "read holding registers" || FuncName(99) != "function 99" {
		t.Fatal(FuncName(99))
	}
	if ExceptionName(2) != "illegal data address" || ExceptionName(42) != "exception 42" {
		t.Fatal(ExceptionName(42))
	}
	if DiagName(DiagListenOnly) != "force listen only mode" || DiagName(77) != "sub-function 77" {
		t.Fatal(DiagName(77))
	}
	if ObjectName(0) != "vendor" || ObjectName(1) != "product code" || ObjectName(2) != "revision" || ObjectName(3) != "vendor URL" ||
		ObjectName(4) != "product name" || ObjectName(5) != "model" || ObjectName(9) != "object 9" {
		t.Fatal(ObjectName(9))
	}
	for f, want := range map[uint8]string{ReadCoils: Coils, WriteCoils: Coils, ReadDiscrete: Discrete, ReadHolding: Holding, MaskWriteRegister: Holding, ReadInput: Input, Diagnostics: ""} {
		if Table(f) != want {
			t.Errorf("Table(%d) = %q", f, Table(f))
		}
	}
}
