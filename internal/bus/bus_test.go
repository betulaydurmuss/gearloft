package bus

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/demo"
	"github.com/betulaydurmuss/gearloft/internal/modbus"
	"github.com/betulaydurmuss/gearloft/internal/packet"
	"github.com/betulaydurmuss/gearloft/internal/pcap"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

var t0 = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

const plc = "192.0.2.10:502"

// lab plays TCP connections into an analysis.
type lab struct {
	t    *testing.T
	b    *Bus
	at   time.Time
	port uint16
}

func newLab(t *testing.T, opt Options) *lab {
	return &lab{t: t, b: New(opt), at: t0, port: 50000}
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func (l *lab) send(src, dst netip.AddrPort, seq, ack uint32, flags packet.Flags, payload []byte) {
	l.t.Helper()
	p, err := packet.Decode(pcap.LinkRaw, packet.IP(packet.Segment{Src: src, Dst: dst, Seq: seq, Ack: ack, Flags: flags, Payload: payload}))
	if err != nil {
		l.t.Fatal(err)
	}
	l.b.Add(p, l.at)
}

// tcp is one connection of the lab.
type tcp struct {
	l      *lab
	c, s   netip.AddrPort
	cs, ss uint32
	tid    uint16
}

// open makes the TCP handshake from a master to a server.
func (l *lab) open(master, server string) *tcp {
	l.t.Helper()
	l.port++
	c := &tcp{l: l, c: netip.AddrPortFrom(netip.MustParseAddr(master), l.port), s: ap(server), cs: 1000, ss: 900000}
	l.send(c.c, c.s, c.cs, 0, packet.SYN, nil)
	l.send(c.s, c.c, c.ss, c.cs+1, packet.SYN|packet.ACK, nil)
	c.cs++
	c.ss++
	return c
}

func (c *tcp) raw(up bool, b []byte) *tcp {
	c.l.t.Helper()
	if up {
		c.l.send(c.c, c.s, c.cs, c.ss, packet.PSH|packet.ACK, b)
		c.cs += uint32(len(b)) //nolint:gosec // small
	} else {
		c.l.send(c.s, c.c, c.ss, c.cs, packet.PSH|packet.ACK, b)
		c.ss += uint32(len(b)) //nolint:gosec // small
	}
	return c
}

// ask sends a request and, when resp is given, its answer.
func (c *tcp) ask(req modbus.Message, resp *modbus.Message) *tcp {
	c.l.t.Helper()
	c.tid++
	req.TID = c.tid
	c.raw(true, modbus.Marshal(req, true))
	if resp != nil {
		resp.TID, resp.Unit, resp.Func = c.tid, req.Unit, req.Func
		c.l.at = c.l.at.Add(5 * time.Millisecond)
		c.raw(false, modbus.Marshal(*resp, false))
	}
	return c
}

func (c *tcp) wait(d time.Duration) *tcp { c.l.at = c.l.at.Add(d); return c }

func (c *tcp) close(up bool, f packet.Flags) {
	c.l.t.Helper()
	if up {
		c.l.send(c.c, c.s, c.cs, c.ss, f|packet.ACK, nil)
	} else {
		c.l.send(c.s, c.c, c.ss, c.cs, f|packet.ACK, nil)
	}
}

func readHolding(unit uint8, addr, qty uint16) modbus.Message {
	return modbus.Message{Unit: unit, Func: modbus.ReadHolding, Addr: addr, Qty: qty}
}

func regs(vs ...uint16) *modbus.Message { return &modbus.Message{Values: vs} }

func writeReg(unit uint8, addr, v uint16) modbus.Message {
	return modbus.Message{Unit: unit, Func: modbus.WriteRegister, Addr: addr, Values: []uint16{v}}
}

func codes(fs []Finding) map[string][]string {
	m := map[string][]string{}
	for _, f := range fs {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func find(t *testing.T, fs []Finding, code string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("no %s in %v", code, codes(fs))
	return Finding{}
}

func TestPoll(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", plc)
	c.ask(readHolding(1, 100, 3), regs(1450, 1420, 3))
	c.wait(time.Second).ask(modbus.Message{Unit: 1, Func: modbus.ReadCoils, Addr: 0, Qty: 3}, &modbus.Message{Bits: []bool{true, false, true}})
	c.ask(writeReg(1, 101, 1500), &modbus.Message{Addr: 101, Values: []uint16{1500}})
	c.ask(modbus.Message{Unit: 1, Func: modbus.WriteCoils, Addr: 0, Bits: []bool{false, true}}, &modbus.Message{Addr: 0, Qty: 2})
	c.ask(modbus.Message{Unit: 1, Func: modbus.ReadWriteRegisters, ReadAddr: 100, ReadQty: 2, Addr: 102, Values: []uint16{4}}, regs(1450, 1500))
	c.ask(modbus.Message{Unit: 1, Func: modbus.MaskWriteRegister, Addr: 103, AndMask: 1, OrMask: 2}, &modbus.Message{Addr: 103, AndMask: 1, OrMask: 2})
	c.ask(modbus.Message{Unit: 1, Func: modbus.Encapsulated, Sub: 14}, &modbus.Message{Sub: 14, Objects: map[uint8]string{0: "Example", 1: "EC-1", 2: "v1"}})
	c.ask(modbus.Message{Unit: 1, Func: modbus.Diagnostics, Sub: 0}, &modbus.Message{Sub: 0})
	c.ask(readHolding(1, 500, 1), &modbus.Message{Exception: true, Code: 2})
	c.ask(modbus.Message{Unit: 1, Func: modbus.WriteRegister, Addr: 7, Values: []uint16{1}}, &modbus.Message{Exception: true, Code: 4})
	c.wait(time.Second).close(true, packet.FIN)

	s := l.b.Summary()
	if s.Connections != 1 || s.Masters != 1 || s.Devices != 1 || s.Servers != 1 || s.Requests != 10 || s.Writes != 5 || s.Exceptions != 2 || s.Unanswered != 0 ||
		s.Functions["read holding registers"] != 2 || s.Info != 1 {
		t.Fatalf("%+v", s)
	}
	d, ok := l.b.Device(plc + "/1")
	if !ok || d.Label != "Example EC-1 v1" || d.Reads != 6 || d.Writes != 5 || d.Exceptions != 2 || d.Tables["coils"] != 3 || len(d.MasterUses) != 1 {
		t.Fatalf("%+v", d.Device)
	}
	cell := func(tb string, a int) Cell {
		for _, c := range d.Cells {
			if c.Table == tb && c.Addr == a {
				return c
			}
		}
		t.Fatalf("no %s %d", tb, a)
		return Cell{}
	}
	if c := cell(modbus.Holding, 100); c.Value != 1450 || c.Reads != 2 || c.Writes != 0 {
		t.Fatalf("%+v", c)
	}
	if c := cell(modbus.Holding, 101); c.Value != 1500 || c.Writes != 1 || c.Min != 1500 || c.Writers[0] != "192.0.2.5" {
		t.Fatalf("%+v", c)
	}
	if c := cell(modbus.Coils, 1); c.Value != 1 || c.Writes != 1 {
		t.Fatalf("%+v", c)
	}
	if c := cell(modbus.Coils, 2); c.Value != 1 || c.Reads != 1 {
		t.Fatalf("%+v", c)
	}
	if len(d.History) != 5 || d.History[0].Refused != "server device failure" || d.History[0].Addr != 7 || d.History[4].Addr != 101 {
		t.Fatalf("%+v", d.History)
	}
	cd, ok := l.Connection("c1")
	if !ok || cd.Ended != "closed by master" || len(cd.Transactions) != 10 || cd.Units[0] != 1 {
		t.Fatalf("%+v", cd.Connection)
	}
	tx := cd.Transactions
	if tx[0].Answer != "ok" || !slices.Equal(tx[0].Values, []int{1450, 1420, 3}) || tx[0].RTT <= 0 {
		t.Fatalf("%+v", tx[0])
	}
	if !slices.Equal(tx[1].Values, []int{1, 0, 1}) || !tx[2].Write || !slices.Equal(tx[3].Values, []int{0, 1}) || !slices.Equal(tx[4].Values, []int{4}) {
		t.Fatalf("%+v", tx[1:5])
	}
	if tx[7].Note != "return query data" || tx[8].Answer != "illegal data address" {
		t.Fatalf("%+v", tx[7:9])
	}
	if _, ok := l.Connection("c2"); ok {
		t.Fatal("c2")
	}
	for _, bad := range []string{"x1", "c", "c0"} {
		if _, ok := l.Connection(bad); ok {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{plc + "/2", plc, "x/1", plc + "/x"} {
		if _, ok := l.b.Device(bad); ok {
			t.Fatal(bad)
		}
	}
	m, ok := l.b.Master(netip.MustParseAddr("::ffff:192.0.2.5"))
	if !ok || m.Requests != 10 || m.Writes != 5 || m.Exceptions != 2 || len(m.Recent) != 1 || len(m.FuncUses) != 8 || len(m.DeviceUses) != 1 || m.Peak != 5 {
		t.Fatalf("%+v", m.Master)
	}
	if _, ok := l.b.Master(netip.MustParseAddr("192.0.2.6")); ok {
		t.Fatal("not a master")
	}
}

// Connection is a test shortcut.
func (l *lab) Connection(id string) (ConnectionDetail, bool) { return l.b.Connection(id) }

func TestEmpty(t *testing.T) {
	b := New(Options{})
	s := b.Summary()
	if s.Frames != 0 || s.Duration != 0 || len(s.Networks) != 0 || len(b.Findings()) != 0 || len(b.Devices()) != 0 || len(b.Masters()) != 0 || len(b.Connections()) != 0 {
		t.Fatalf("%+v", s)
	}
	if a := b.Activity(); len(a.Requests) != 0 {
		t.Fatal(a)
	}
	d := b.Learn()
	if len(d.Policy.Masters) != 0 || d.Policy.MaxRate != 0 || !strings.Contains(d.Text("x"), "Drafted by gearloft from x.") {
		t.Fatal(d.Text("x"))
	}
}

func TestReassembly(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", plc)
	two := append(modbus.Marshal(modbus.Message{TID: 1, Unit: 1, Func: modbus.ReadHolding, Addr: 0, Qty: 1}, true),
		modbus.Marshal(modbus.Message{TID: 2, Unit: 1, Func: modbus.ReadHolding, Addr: 1, Qty: 1}, true)...)
	// Out of order, then a repeat of the start, then the rest.
	l.send(c.c, c.s, c.cs+5, c.ss, packet.ACK, two[5:9])
	l.send(c.c, c.s, c.cs, c.ss, packet.ACK, two[:5])
	l.send(c.c, c.s, c.cs, c.ss, packet.ACK, two[:3])
	l.send(c.c, c.s, c.cs+3, c.ss, packet.ACK, two[3:12])
	l.send(c.c, c.s, c.cs+9, c.ss, packet.ACK, two[9:])
	c.cs += uint32(len(two))
	c.raw(false, modbus.Marshal(modbus.Message{TID: 2, Unit: 1, Func: modbus.ReadHolding, Values: []uint16{9}}, false))
	c.raw(false, modbus.Marshal(modbus.Message{TID: 1, Unit: 1, Func: modbus.ReadHolding, Values: []uint16{8}}, false))
	// A response nobody asked for, and one for the wrong unit.
	c.raw(false, modbus.Marshal(modbus.Message{TID: 9, Unit: 1, Func: modbus.ReadHolding, Values: []uint16{7}}, false))
	c.tid = 2
	c.ask(readHolding(1, 3, 1), nil)
	c.raw(false, modbus.Marshal(modbus.Message{TID: 3, Unit: 4, Func: modbus.ReadHolding, Values: []uint16{7}}, false))
	cd, _ := l.Connection("c1")
	if cd.Requests != 3 || cd.Orphans != 2 || cd.Transactions[0].Values[0] != 8 || cd.Transactions[1].Values[0] != 9 || cd.Transactions[2].Answer != "waiting" {
		t.Fatalf("%+v", cd)
	}
	// A gap that never closes loses the rest of the stream.
	g := l.open("192.0.2.6", plc)
	for i := range maxPending + 1 {
		l.send(g.c, g.s, g.cs+100+uint32(i)*20, g.ss, packet.ACK, make([]byte, 10)) //nolint:gosec // small
	}
	g.ask(readHolding(1, 0, 1), regs(1))
	if s := l.b.Summary(); s.Connections != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestNotModbus(t *testing.T) {
	l := newLab(t, Options{})
	h := l.open("192.0.2.5", "192.0.2.10:80")
	h.raw(true, []byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"))
	h.raw(false, []byte("HTTP/1.1 200 OK\r\n\r\n"))
	// A server that talks first, too much.
	s := l.open("192.0.2.5", "192.0.2.10:25")
	s.raw(false, make([]byte, 5000))
	s.raw(true, modbus.Marshal(readHolding(1, 0, 1), true))
	// Too short to tell, then closed.
	q := l.open("192.0.2.5", plc)
	q.raw(true, []byte{0, 1, 0})
	q.close(true, packet.RST)
	if s := l.b.Summary(); s.Connections != 0 || s.Frames == 0 || s.ModbusFrames != 0 {
		t.Fatalf("%+v", s)
	}
	// A server port seen first, before the handshake: a capture started late.
	l2 := newLab(t, Options{})
	l2.send(ap("192.0.2.5:50001"), ap(plc), 10, 20, packet.PSH|packet.ACK, modbus.Marshal(modbus.Message{TID: 1, Unit: 1, Func: modbus.ReadHolding, Addr: 0, Qty: 1}, true))
	l2.send(ap(plc), ap("192.0.2.5:50001"), 20, 22, packet.PSH|packet.ACK, modbus.Marshal(modbus.Message{TID: 1, Unit: 1, Func: modbus.ReadHolding, Values: []uint16{5}}, false))
	if cs := l2.b.Connections(); len(cs) != 1 || cs[0].Master != "192.0.2.5" || cs[0].Unanswered != 0 {
		t.Fatalf("%+v", cs)
	}
}

func TestReuseAndEnd(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", plc)
	c.ask(readHolding(1, 0, 1), regs(1))
	// The same four-tuple opens again.
	l.port--
	d := l.open("192.0.2.5", plc)
	d.ask(readHolding(1, 0, 1), nil)
	d.close(false, packet.RST)
	cs := l.b.Connections()
	if len(cs) != 2 || cs[0].Ended != "replaced by a new connection" || cs[1].Ended != "reset by device" || cs[1].Unanswered != 1 {
		t.Fatalf("%+v", cs)
	}
	// A request whose identifier is used again before its answer.
	e := l.open("192.0.2.5", plc)
	e.ask(readHolding(1, 0, 1), nil)
	e.tid = 0
	e.ask(readHolding(1, 0, 1), regs(1))
	cd, _ := l.Connection("c3")
	if cd.Unanswered != 1 || cd.Transactions[0].Answer != "no answer" || cd.Ended != "open" {
		t.Fatalf("%+v", cd)
	}
	// Timeouts: a request still waiting at the end of a long capture.
	e.ask(readHolding(1, 0, 1), nil)
	e.wait(5*time.Second).ask(readHolding(1, 0, 1), regs(1))
	cd, _ = l.Connection("c3")
	if cd.Unanswered != 2 {
		t.Fatalf("%+v", cd.Connection)
	}
}

func TestMalformed(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.42", plc)
	c.ask(readHolding(1, 0, 1), regs(1))
	c.raw(true, []byte{0, 2, 0, 9, 0, 6, 1, 3, 0, 0, 0, 1})
	c.raw(true, modbus.Marshal(modbus.Message{TID: 3, Unit: 1, Func: modbus.ReadHolding, Addr: 0, Qty: 1}, true))
	d := l.open("192.0.2.43", plc)
	d.ask(readHolding(1, 0, 1), nil)
	d.raw(false, []byte{0, 1, 0, 0, 0, 3, 1, 3, 1})
	l.at = l.at.Add(time.Second)
	d.raw(false, []byte{0, 1, 0, 0, 0, 3, 1, 3, 1})
	fs := l.b.Findings()
	if got := codes(fs)["malformed"]; !slices.Equal(got, []string{"192.0.2.10"}) && !slices.Equal(got, []string{"192.0.2.10", "192.0.2.42"}) {
		t.Fatalf("%v", got)
	}
	if s := l.b.Summary(); s.Malformed != 2 || s.Requests != 2 {
		t.Fatalf("%+v", s)
	}
}

func plantPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyChecks(t *testing.T) {
	l := newLab(t, Options{Policy: plantPolicy(t)})
	op := l.open("192.0.2.31", plc)
	op.ask(writeReg(1, 100, 2600), &modbus.Message{Addr: 100, Values: []uint16{2600}})
	op.ask(modbus.Message{Unit: 1, Func: modbus.WriteRegisters, Addr: 100, Values: []uint16{1200, 1900}}, &modbus.Message{Addr: 100, Qty: 2})
	sc := l.open("192.0.2.5", plc)
	sc.ask(writeReg(1, 101, 1900), &modbus.Message{Exception: true, Code: 3})
	sc.ask(modbus.Message{Unit: 1, Func: modbus.WriteCoil, Addr: 3, Bits: []bool{true}}, &modbus.Message{Addr: 3, Bits: []bool{true}})
	fs := l.b.Findings()
	got := codes(fs)
	if !slices.Equal(got["unauthorized-write"], []string{"192.0.2.31"}) || !slices.Equal(got["setpoint-out-of-range"], []string{plc + "/1", plc + "/1"}) ||
		!slices.Equal(got["unknown-master"], []string{"192.0.2.31"}) {
		t.Fatalf("%v", got)
	}
	u := find(t, fs, "unauthorized-write")
	if u.Count != 2 || !strings.Contains(u.Detail, "192.0.2.10/1 holding registers 100-199") || u.Devices[0] != plc+"/1" {
		t.Fatalf("%+v", u)
	}
	r := find(t, fs, "setpoint-out-of-range")
	if r.Count != 1 || !strings.Contains(r.Detail, "register 100 was written 2600") || !strings.Contains(r.Detail, "(pump 1 speed rpm)") {
		t.Fatalf("%+v", r)
	}
	d, _ := l.b.Device(plc + "/1")
	if d.Worst != Bad || len(d.Findings) != 3 || d.History[0].Flag != "" || !strings.HasPrefix(d.History[1].Flag, "outside") || d.History[2].Flag != "not allowed by the policy" {
		t.Fatalf("%+v %+v", d.Findings, d.History)
	}
	flags := 0
	for _, c := range d.Cells {
		if c.Flag != "" {
			flags++
		}
	}
	if flags != 2 {
		t.Fatalf("%+v", d.Cells)
	}
	ms := l.b.Masters()
	if len(ms) != 2 || ms[0].Addr != "192.0.2.5" || !ms[0].Known || ms[1].Known || ms[1].Worst != Bad {
		t.Fatalf("%+v", ms)
	}
	if cs := l.b.Connections(); cs[0].Worst != Bad || cs[1].Worst != Bad {
		t.Fatalf("%+v", cs)
	}
	// A policy with networks and no masters names masters from outside.
	p, _ := policy.Load(strings.NewReader("network 192.0.2.0/24\n"), "x")
	l2 := newLab(t, Options{Policy: p})
	l2.open("198.51.100.9", plc).ask(readHolding(1, 0, 1), regs(1))
	l2.open("192.0.2.9", plc).ask(readHolding(1, 0, 1), regs(1))
	if f := find(t, l2.b.Findings(), "unknown-master"); f.Subject != "198.51.100.9" || !strings.Contains(f.Detail, "outside the policy's networks") {
		t.Fatalf("%+v", f)
	}
}

func TestDiagnostics(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.41", plc)
	c.ask(modbus.Message{Unit: 1, Func: modbus.Diagnostics, Sub: modbus.DiagListenOnly}, nil)
	f := find(t, l.b.Findings(), "diagnostic-control")
	if f.Subject != plc+"/1" || f.Hosts[0] != "192.0.2.41" || !strings.Contains(f.Detail, "force listen only mode") {
		t.Fatalf("%+v", f)
	}
	cd, _ := l.Connection("c1")
	if cd.Transactions[0].Note != "force listen only mode" || len(cd.Findings) != 1 {
		t.Fatalf("%+v", cd)
	}
	p, _ := policy.Load(strings.NewReader("diagnostics allow\n"), "x")
	l2 := newLab(t, Options{Policy: p})
	l2.open("192.0.2.41", plc).ask(modbus.Message{Unit: 1, Func: modbus.Diagnostics, Sub: modbus.DiagRestart}, &modbus.Message{Sub: 1})
	if len(codes(l2.b.Findings())["diagnostic-control"]) != 0 {
		t.Fatal("allowed diagnostics raised")
	}
}

func TestScans(t *testing.T) {
	l := newLab(t, Options{})
	s := l.open("203.0.113.66", plc)
	for _, f := range []uint8{7, 11, 12} {
		s.ask(modbus.Message{Unit: 1, Func: f}, &modbus.Message{Exception: true, Code: 1})
	}
	for u := uint8(1); u <= 8; u++ {
		s.ask(readHolding(u, 0, 1), &modbus.Message{Exception: true, Code: 11})
	}
	for i := range uint16(10) {
		s.ask(readHolding(1, 1000+i, 1), &modbus.Message{Exception: true, Code: 2})
	}
	s.ask(modbus.Message{Unit: 0, Func: modbus.WriteRegister, Addr: 1, Values: []uint16{0}}, nil)
	s.ask(modbus.Message{Unit: 1, Func: modbus.Encapsulated, Sub: 14}, &modbus.Message{Sub: 14, Objects: map[uint8]string{0: "x"}})
	fs := l.b.Findings()
	got := codes(fs)
	for _, code := range []string{"function-scan", "unit-scan", "address-sweep", "broadcast-write", "device-identification"} {
		if !slices.Equal(got[code], []string{"203.0.113.66"}) {
			t.Errorf("%s: %v", code, got[code])
		}
	}
	if f := find(t, fs, "function-scan"); f.Detail != "was told 'illegal function' for 3 function codes: 7, 11, 12" {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "address-sweep"); f.Devices[0] != plc+"/1" {
		t.Fatalf("%+v", f)
	}
	if s := l.b.Summary(); s.Unanswered != 0 {
		t.Fatalf("broadcast counted as unanswered: %+v", s)
	}
	d := l.b.Learn()
	if len(d.Skipped) != 1 || d.Skipped[0].What != "203.0.113.66" || len(d.Policy.Masters) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestRatesAndToggles(t *testing.T) {
	l := newLab(t, Options{Policy: plantPolicy(t)})
	c := l.open("192.0.2.5", plc)
	for i := range 25 {
		c.ask(modbus.Message{Unit: 1, Func: modbus.WriteCoil, Addr: 4, Bits: []bool{i%2 == 0}}, &modbus.Message{Addr: 4, Bits: []bool{i%2 == 0}})
	}
	c.wait(30*time.Second).ask(readHolding(1, 0, 1), nil)
	for range 20 {
		c.ask(readHolding(2, 0, 1), &modbus.Message{Exception: true, Code: 6})
	}
	for range 3 {
		c.ask(readHolding(3, 0, 1), nil)
	}
	c.wait(10*time.Second).ask(readHolding(3, 0, 1), regs(1))
	fs := l.b.Findings()
	got := codes(fs)
	if !slices.Equal(got["write-flood"], []string{"192.0.2.5"}) || !slices.Equal(got["rapid-toggle"], []string{plc + "/1"}) ||
		!slices.Equal(got["exception-rate"], []string{plc + "/2"}) || !slices.Equal(got["no-response"], []string{plc + "/3"}) {
		t.Fatalf("%v", got)
	}
	if f := find(t, fs, "write-flood"); f.Count != 1 || !strings.Contains(f.Detail, "wrote 25 times in one second, over the limit of 20") {
		t.Fatalf("%+v", f)
	}
	if f := find(t, fs, "rapid-toggle"); !strings.Contains(f.Detail, "coil 4 changed 24 times") {
		t.Fatalf("%+v", f)
	}
	d, _ := l.b.Device(plc + "/1")
	if d.Unanswered != 1 || len(d.Cells) != 2 || d.Cells[0].Changes != 24 {
		t.Fatalf("%+v", d.Device)
	}
	m, _ := l.b.Master(netip.MustParseAddr("192.0.2.5"))
	if m.Peak != 25 || m.Worst != Warn || len(m.Findings) != 2 {
		t.Fatalf("%+v", m)
	}
	dr := l.b.Learn()
	if dr.Policy.MaxRate != 50 || len(dr.Policy.Masters) != 1 || len(dr.Policy.Writers) != 1 || dr.Policy.Writers[0].Span.String() != "4" {
		t.Fatalf("%+v", dr.Policy)
	}
}

func TestOddPortAndNetworks(t *testing.T) {
	l := newLab(t, Options{})
	l.open("192.0.2.5", "192.0.2.13:5020").ask(readHolding(1, 0, 1), regs(1))
	l.open("192.0.2.6", "192.0.2.13:5020").ask(readHolding(1, 0, 1), regs(1))
	l.open("198.51.100.5", plc).ask(readHolding(1, 0, 1), regs(1))
	l.open("10.1.2.3", plc).ask(readHolding(1, 0, 1), regs(1))
	l.open("2001:db8::5", "[2001:db8::10]:502").ask(readHolding(1, 0, 1), regs(1))
	f := find(t, l.b.Findings(), "odd-port")
	if f.Subject != "192.0.2.13:5020" || f.Count != 2 || len(f.Hosts) != 2 {
		t.Fatalf("%+v", f)
	}
	s := l.b.Summary()
	if !slices.Equal(s.Networks, []string{"192.0.2.0/24", "2001:db8::/64", "10.1.2.0/24"}) {
		t.Fatalf("%v", s.Networks)
	}
	ds := l.b.Devices()
	if len(ds) != 3 || ds[0].Server != "192.0.2.10:502" || ds[2].Server != "[2001:db8::10]:502" || !ds[0].Local {
		t.Fatalf("%+v", ds)
	}
	d := l.b.Learn()
	if !slices.Equal(d.Policy.Ports, []uint16{502, 5020}) {
		t.Fatalf("%+v", d.Policy.Ports)
	}
	p, _ := policy.Load(strings.NewReader("modbus-ports 5020\n"), "x")
	l2 := newLab(t, Options{Policy: p})
	l2.open("192.0.2.5", "192.0.2.13:5020").ask(readHolding(1, 0, 1), regs(1))
	if len(l2.b.Findings()) != 0 || len(l2.b.Learn().Policy.Ports) != 1 {
		t.Fatal("5020 is a Modbus port here")
	}
}

func TestLearnWriters(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", "192.0.2.12:5020")
	for _, a := range []uint16{10, 12, 30, 31} {
		c.ask(writeReg(2, a, 1), &modbus.Message{Addr: a, Values: []uint16{1}})
	}
	e := l.open("192.0.2.6", "192.0.2.12:5020")
	e.ask(writeReg(2, 31, 2), &modbus.Message{Addr: 31, Values: []uint16{2}})
	d := l.b.Learn()
	var lines []string
	for _, w := range d.Policy.Writers {
		lines = append(lines, w.Text()+" "+w.Prefixes[len(w.Prefixes)-1].String())
	}
	want := []string{"192.0.2.12:5020/2 holding registers 10-12 192.0.2.5/32", "192.0.2.12:5020/2 holding registers 30 192.0.2.5/32", "192.0.2.12:5020/2 holding registers 31 192.0.2.6/32"}
	if !slices.Equal(lines, want) {
		t.Fatalf("%q", lines)
	}
	text := d.Text("plant.pcap")
	if _, err := policy.Load(strings.NewReader(text), "draft"); err != nil {
		t.Fatal(err, text)
	}
}

func TestLimits(t *testing.T) {
	l := newLab(t, Options{MaxConns: 1, MaxDevices: 1, MaxCells: 2, MaxEvents: 2, MaxFindings: 1, MaxSeconds: 1})
	c := l.open("203.0.113.66", plc)
	c.ask(readHolding(1, 0, 5), regs(1, 2, 3, 4, 5))
	c.ask(readHolding(2, 0, 1), regs(1))
	c.wait(time.Second).ask(writeReg(1, 9, 1), &modbus.Message{Addr: 9, Values: []uint16{1}})
	c.ask(modbus.Message{Unit: 0, Func: modbus.WriteRegister, Addr: 1, Values: []uint16{0}}, nil)
	l.open("192.0.2.6", plc)
	s := l.b.Summary()
	if s.Devices != 1 || s.Dropped != 4 || s.Requests != 4 {
		t.Fatalf("%+v", s)
	}
	cd, _ := l.Connection("c1")
	if len(cd.Transactions) != 2 || cd.Omitted != 2 {
		t.Fatalf("%+v", cd)
	}
	d, _ := l.b.Device(plc + "/1")
	if len(d.Cells) != 2 || len(l.b.Findings()) > 1 {
		t.Fatalf("%+v", d.Cells)
	}
}

func TestLongCapture(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", plc)
	for range 3 {
		c.ask(readHolding(1, 0, 1), regs(1)).wait(20 * time.Minute)
	}
	a := l.b.Activity()
	if a.Step != 8 || len(a.Requests) > 600 || a.Requests[0] != 1 {
		t.Fatalf("%v %d", a.Step, len(a.Requests))
	}
	m, _ := l.b.Master(netip.MustParseAddr("192.0.2.5"))
	if len(m.Series.Counts) != len(a.Requests) {
		t.Fatal(len(m.Series.Counts))
	}
}

func TestManyWrites(t *testing.T) {
	l := newLab(t, Options{})
	c := l.open("192.0.2.5", plc)
	for i := range maxWrites + maxChanges + 5 {
		c.ask(writeReg(1, 1, uint16(i)), &modbus.Message{Addr: 1, Values: []uint16{uint16(i)}}) //nolint:gosec // small
	}
	vals := make([]uint16, 20)
	c.ask(modbus.Message{Unit: 1, Func: modbus.WriteRegisters, Addr: 0, Values: vals}, &modbus.Message{Addr: 0, Qty: 20})
	d, _ := l.b.Device(plc + "/1")
	if len(d.History) != maxWrites || len(d.History[0].Values) != 16 || d.Cells[1].Changes != maxChanges {
		t.Fatalf("%d %d", len(d.History), d.Cells[1].Changes)
	}
}

func TestDemo(t *testing.T) {
	b := New(Options{Policy: plantPolicy(t)})
	for _, f := range demo.Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		b.Add(p, demo.Start.Add(f.At))
	}
	if len(codes(b.Findings())) != len(Checks) {
		t.Fatalf("%v", codes(b.Findings()))
	}
	for _, d := range b.Devices() {
		if _, ok := b.Device(d.Key); !ok {
			t.Fatal(d.Key)
		}
	}
	for _, c := range b.Connections() {
		if _, ok := b.Connection(c.ID); !ok {
			t.Fatal(c.ID)
		}
	}
}

func TestHelpers(t *testing.T) {
	if Rank(Bad) != 3 || Rank(Warn) != 2 || Rank(Info) != 1 || Rank("") != 0 {
		t.Fatal("Rank")
	}
	if c := CheckFor("nope"); c.Level != Warn || c.Title != "nope" {
		t.Fatalf("%+v", c)
	}
	seen := map[string]bool{}
	for _, c := range Checks {
		if seen[c.Code] || c.Why == "" || c.Fix == "" || Rank(c.Level) == 0 {
			t.Fatalf("%+v", c)
		}
		seen[c.Code] = true
	}
	if plural(1, "write") != "1 write" || plural(2, "write") != "2 writes" || plural(3, "process") != "3 processes" {
		t.Fatal("plural")
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b and 1 more" || list([]string{"a"}, 2) != "a" {
		t.Fatal("list")
	}
	if compareKeys("x", "y") >= 0 || compareKeys("192.0.2.1:502/10", "192.0.2.1:502/9") <= 0 {
		t.Fatal("compareKeys")
	}
	if got := sortAddrs([]string{"b", "a"}); got[0] != "a" {
		t.Fatal(got)
	}
	if got := sortAddrs(nil); got == nil {
		t.Fatal("nil")
	}
	if f, l := span(nil); !f.IsZero() || !l.IsZero() {
		t.Fatal("span")
	}
}
