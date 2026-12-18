// Package demo writes a made-up capture for trying gearloft without one
// of one's own: ten minutes of a small water works' Modbus TCP, seen on
// the control network. A SCADA server polls the pump station PLC, the
// filter PLC and three remote units behind a serial gateway; a historian
// reads along and the engineering station changes a setpoint. Along the
// way: an office laptop writes the pump coils, an operator panel sets a
// pump speed far past its limit, something tells the filter PLC to go
// silent, a vendor tool asks every device who it is, a scanner tries
// every function code, walks the gateway's unit identifiers, a remote unit turns polls away
// while busy, another
// probes for registers that do not exist, a test script toggles a valve
// coil back and forth and floods writes, someone writes to every unit at
// once, a remote unit stops answering, a forgotten gateway serves Modbus
// on port 5020 and something sends garbage to port 502. The policy is
// what the works means to allow. Every address is from the documentation
// ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
package demo

import (
	"cmp"
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/modbus"
	"github.com/betulaydurmuss/gearloft/internal/packet"
	"github.com/betulaydurmuss/gearloft/internal/pcap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 600 * time.Second

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func host(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) } //nolint:gosec // host numbers are small

// The devices and the hosts with a part in the story.
var (
	pumps    = ap("192.0.2.10:502")
	filters  = ap("192.0.2.11:502")
	gateway  = ap("192.0.2.12:502")
	oldGate  = ap("192.0.2.13:5020")
	scada    = host(5)
	eng      = host(6)
	historan = host(7)
	panel    = host(31)
	laptop   = host(40)
	tester   = host(41)
	junk     = host(42)
	vendor   = netip.MustParseAddr("198.51.100.23")
	scanner  = netip.MustParseAddr("203.0.113.66")
)

// Policy is what the demo works means to allow.
const Policy = `# The water works: two PLCs and a gateway to three remote units.
network 192.0.2.0/24

# The SCADA server, the engineering station and the historian.
master 192.0.2.5 192.0.2.6 192.0.2.7

# Only SCADA runs the pumps; setpoints are SCADA's and engineering's.
writer 192.0.2.10/1 coils 0-15 192.0.2.5
writer 192.0.2.10/1 holding 100-199 192.0.2.5 192.0.2.6
writer 192.0.2.11/1 coils 0-31 192.0.2.5
writer 192.0.2.11/1 holding 200-299 192.0.2.5 192.0.2.6
writer 192.0.2.12 coils * 192.0.2.5
writer 192.0.2.12 holding * 192.0.2.5

range 192.0.2.10/1 100 0 1800 pump 1 speed rpm
range 192.0.2.10/1 101 0 1800 pump 2 speed rpm
range 192.0.2.11/1 200 10 80 backwash percent

diagnostics deny
max-rate 20
`

// msg is one TCP segment before its sequence numbers are known.
type msg struct {
	at    float64
	c     *conn
	up    bool
	flags packet.Flags
	data  []byte
}

type gen struct {
	rng   *rand.Rand
	msgs  []msg
	ports map[netip.Addr]uint16
}

// conn is one TCP connection of the demo.
type conn struct {
	g      *gen
	c, s   netip.AddrPort
	cs, ss uint32
	tid    uint16
}

func (g *gen) open(at float64, master netip.Addr, server netip.AddrPort) *conn {
	g.ports[master]++
	c := &conn{g: g, c: netip.AddrPortFrom(master, 50000+g.ports[master]), s: server, cs: 1000 + uint32(g.rng.IntN(1<<20)), ss: 7000000 + uint32(g.rng.IntN(1<<20))} //nolint:gosec // small
	g.msgs = append(g.msgs, msg{at: at, c: c, up: true, flags: packet.SYN}, msg{at: at + 0.0004, c: c, flags: packet.SYN | packet.ACK})
	return c
}

func (c *conn) send(at float64, up bool, b []byte) {
	c.g.msgs = append(c.g.msgs, msg{at: at, c: c, up: up, flags: packet.PSH | packet.ACK, data: b})
}

func (c *conn) close(at float64, up bool, f packet.Flags) {
	c.g.msgs = append(c.g.msgs, msg{at: at, c: c, up: up, flags: f | packet.ACK})
}

// ask sends a request and, unless resp is nil, its answer a little later.
func (c *conn) ask(at float64, req modbus.Message, resp *modbus.Message) {
	c.tid++
	req.TID = c.tid
	c.send(at, true, modbus.Marshal(req, true))
	if resp != nil {
		resp.TID, resp.Unit, resp.Func = c.tid, req.Unit, req.Func
		c.send(at+0.003+float64(c.g.rng.IntN(5))/1000, false, modbus.Marshal(*resp, false))
	}
}

// read asks for qty registers or bits and answers with vals.
func (c *conn) read(at float64, unit, f uint8, addr, qty uint16, vals []uint16) {
	resp := modbus.Message{}
	switch f {
	case modbus.ReadCoils, modbus.ReadDiscrete:
		for _, v := range vals {
			resp.Bits = append(resp.Bits, v != 0)
		}
	default:
		resp.Values = vals
	}
	c.ask(at, modbus.Message{Unit: unit, Func: f, Addr: addr, Qty: qty}, &resp)
}

// writeRegs writes registers and gets them acknowledged.
func (c *conn) writeRegs(at float64, unit uint8, addr uint16, vals ...uint16) {
	if len(vals) == 1 {
		c.ask(at, modbus.Message{Unit: unit, Func: modbus.WriteRegister, Addr: addr, Values: vals}, &modbus.Message{Addr: addr, Values: vals})
		return
	}
	c.ask(at, modbus.Message{Unit: unit, Func: modbus.WriteRegisters, Addr: addr, Values: vals}, &modbus.Message{Addr: addr, Qty: uint16(len(vals))}) //nolint:gosec // small
}

// writeCoil writes one coil and gets it acknowledged.
func (c *conn) writeCoil(at float64, unit uint8, addr uint16, on bool) {
	c.ask(at, modbus.Message{Unit: unit, Func: modbus.WriteCoil, Addr: addr, Bits: []bool{on}}, &modbus.Message{Addr: addr, Bits: []bool{on}})
}

func exc(code uint8) *modbus.Message { return &modbus.Message{Exception: true, Code: code} }

// Frames returns the demo capture, in time order.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(5, 2)), ports: map[netip.Addr]uint16{}} //nolint:gosec // a demo, not a secret
	g.scada()
	g.historian()
	g.engineering()
	g.problems()
	return g.frames()
}

// frames gives every message its sequence numbers in time order.
func (g *gen) frames() []Frame {
	slices.SortStableFunc(g.msgs, func(a, b msg) int { return cmp.Compare(a.at, b.at) })
	out := make([]Frame, 0, len(g.msgs))
	for _, m := range g.msgs {
		c := m.c
		s := packet.Segment{Src: c.c, Dst: c.s, Seq: c.cs, Ack: c.ss, Flags: m.flags, Payload: m.data}
		if !m.up {
			s = packet.Segment{Src: c.s, Dst: c.c, Seq: c.ss, Ack: c.cs, Flags: m.flags, Payload: m.data}
		}
		if m.flags.Has(packet.SYN) && !m.flags.Has(packet.ACK) {
			s.Ack = 0
		}
		n := uint32(len(m.data)) //nolint:gosec // segments are small
		if m.flags.Has(packet.SYN) || m.flags.Has(packet.FIN) {
			n++
		}
		if m.up {
			c.cs += n
		} else {
			c.ss += n
		}
		out = append(out, Frame{At: time.Duration(m.at * float64(time.Second)), Data: packet.Ethernet(s)})
	}
	return out
}

func (g *gen) level(base, spread int) uint16 { return uint16(base + g.rng.IntN(spread)) } //nolint:gosec // small

// scada polls every device every five seconds and runs the pumps.
func (g *gen) scada() {
	p := g.open(0.5, scada, pumps)
	f := g.open(0.6, scada, filters)
	gw := g.open(0.7, scada, gateway)
	for at := 1.0; at < 600; at += 5 {
		p.read(at, 1, modbus.ReadCoils, 0, 8, []uint16{1, 1, 0, 0, 1, 0, 0, 0})
		p.read(at+0.05, 1, modbus.ReadHolding, 100, 4, []uint16{1450, 1420, 3, 0})
		p.read(at+0.1, 1, modbus.ReadInput, 0, 6, []uint16{g.level(410, 20), g.level(380, 20), g.level(52, 6), 7, 0, g.level(1200, 40)})
		f.read(at+0.15, 1, modbus.ReadHolding, 200, 3, []uint16{40, 12, 600})
		f.read(at+0.2, 1, modbus.ReadInput, 10, 4, []uint16{g.level(88, 10), g.level(120, 8), 3, 1})
		f.read(at+0.25, 1, modbus.ReadDiscrete, 0, 8, []uint16{1, 0, 1, 1, 0, 0, 0, 0})
		for u := uint8(1); u <= 3; u++ {
			if u == 3 && at >= 380 {
				// Remote unit 3 loses its radio link: the gateway passes
				// requests on and nothing comes back.
				gw.ask(at+0.3+float64(u)/10, modbus.Message{Unit: u, Func: modbus.ReadHolding, Addr: 0, Qty: 4}, nil)
				continue
			}
			if u == 2 && at >= 420 && int(at)%10 == 1 {
				// Remote unit 2 is busy with a firmware check and turns
				// away every other poll.
				gw.ask(at+0.3+float64(u)/10, modbus.Message{Unit: u, Func: modbus.ReadHolding, Addr: 0, Qty: 4}, exc(6))
				continue
			}
			gw.read(at+0.3+float64(u)/10, u, modbus.ReadHolding, 0, 4, []uint16{g.level(200, 30), g.level(90, 10), 1, uint16(u)})
		}
	}
	// The night shift starts pump 3 and adjusts the speeds.
	p.writeCoil(120, 1, 2, true)
	p.writeRegs(121, 1, 100, 1500, 1480)
	p.writeCoil(300, 1, 2, false)
	f.writeCoil(240, 1, 5, true)
	f.writeCoil(270, 1, 5, false)
	for at := 60.0; at < 600; at += 120 {
		gw.writeCoil(at, 2, 0, true)
		gw.writeRegs(at+0.5, 1, 10, 75)
	}
	p.close(599.5, true, packet.FIN)
}

// historian reads every input of the PLCs once a minute.
func (g *gen) historian() {
	for at := 10.0; at < 600; at += 60 {
		h := g.open(at, historan, pumps)
		h.read(at+0.01, 1, modbus.ReadInput, 0, 16, []uint16{410, 380, 52, 7, 0, 1200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		h.read(at+0.02, 1, modbus.ReadHolding, 100, 8, []uint16{1450, 1420, 3, 0, 0, 0, 0, 0})
		h.close(at+0.03, true, packet.FIN)
		f := g.open(at+0.5, historan, filters)
		f.read(at+0.51, 1, modbus.ReadInput, 10, 8, []uint16{88, 120, 3, 1, 0, 0, 0, 0})
		f.close(at+0.52, true, packet.FIN)
	}
}

// engineering changes the backwash setpoint during the morning check.
func (g *gen) engineering() {
	e := g.open(200, eng, filters)
	e.read(200.1, 1, modbus.ReadHolding, 200, 10, []uint16{40, 12, 600, 0, 0, 0, 0, 0, 0, 0})
	e.writeRegs(201, 1, 200, 45)
	e.read(202, 1, modbus.ReadHolding, 200, 1, []uint16{45})
	e.close(205, true, packet.FIN)
}

func (g *gen) problems() {
	// An office laptop runs the pumps from a spreadsheet.
	l := g.open(150, laptop, pumps)
	l.read(150.1, 1, modbus.ReadCoils, 0, 8, []uint16{1, 1, 1, 0, 1, 0, 0, 0})
	l.writeCoil(151, 1, 0, false)
	l.writeCoil(152, 1, 1, false)
	l.writeCoil(170, 1, 0, true)
	l.writeCoil(171, 1, 1, true)
	l.close(175, true, packet.FIN)

	// An operator panel sets pump 1 far past its limit.
	op := g.open(330, panel, pumps)
	op.writeRegs(331, 1, 100, 2600)
	op.writeRegs(345, 1, 100, 1450)
	op.close(350, true, packet.FIN)

	// Something tells the filter PLC to go silent, then to restart.
	d := g.open(420, tester, filters)
	d.ask(420.1, modbus.Message{Unit: 1, Func: modbus.Diagnostics, Sub: modbus.DiagListenOnly}, nil)
	d.ask(440, modbus.Message{Unit: 1, Func: modbus.Diagnostics, Sub: modbus.DiagRestart}, &modbus.Message{Sub: modbus.DiagRestart})

	// A test script toggles the backwash valve and floods writes.
	for i := 0; i < 8; i++ {
		d.writeCoil(450+float64(i), 1, 7, i%2 == 0)
	}
	for i := 0; i < 30; i++ {
		d.writeRegs(470+float64(i)/40, 1, 210, uint16(i)) //nolint:gosec // small
	}
	d.close(480, true, packet.FIN)

	// A vendor tool asks every device who it is.
	idents := map[netip.AddrPort]map[uint8]string{
		pumps:   {0: "Example Controls", 1: "EC-410", 2: "v4.2.1"},
		filters: {0: "Example Controls", 1: "EC-220", 2: "v3.0.8"},
		gateway: {0: "Sample Gateways", 1: "SG-8", 2: "v1.9"},
	}
	for i, s := range []netip.AddrPort{pumps, filters, gateway} {
		v := g.open(90+float64(i), vendor, s)
		v.ask(90.1+float64(i), modbus.Message{Unit: 1, Func: modbus.Encapsulated, Sub: 14}, &modbus.Message{Sub: 14, Objects: idents[s]})
		v.read(90.3+float64(i), 1, modbus.ReadHolding, 0, 10, []uint16{0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		v.close(91+float64(i), true, packet.FIN)
	}

	// A scanner tries every function code on the pumps and walks the
	// gateway's unit identifiers.
	s := g.open(500, scanner, pumps)
	for i, fc := range []uint8{7, 11, 12, 17, 20, 21, 24} {
		s.ask(500.1+float64(i)/10, modbus.Message{Unit: 1, Func: fc}, exc(1))
	}
	s.close(502, false, packet.RST)
	w := g.open(503, scanner, gateway)
	for u := uint8(1); u <= 16; u++ {
		if u <= 3 {
			w.read(503+float64(u)/10, u, modbus.ReadHolding, 0, 1, []uint16{1})
			continue
		}
		w.ask(503+float64(u)/10, modbus.Message{Unit: u, Func: modbus.ReadHolding, Addr: 0, Qty: 1}, exc(11))
	}
	w.close(506, true, packet.FIN)

	// The laptop probes for registers that do not exist.
	pr := g.open(520, laptop, filters)
	for i := 0; i < 14; i++ {
		pr.ask(520+float64(i)/10, modbus.Message{Unit: 1, Func: modbus.ReadHolding, Addr: uint16(1000 + i*100), Qty: 10}, exc(2)) //nolint:gosec // small
	}
	pr.close(522, true, packet.FIN)

	// Someone writes to every unit behind the gateway at once.
	b := g.open(540, laptop, gateway)
	b.ask(540.1, modbus.Message{Unit: 0, Func: modbus.WriteRegister, Addr: 10, Values: []uint16{0}}, nil)
	b.close(541, true, packet.FIN)

	// A forgotten gateway serves Modbus on port 5020.
	o := g.open(30, scada, oldGate)
	for at := 31.0; at < 600; at += 60 {
		o.read(at, 1, modbus.ReadInput, 0, 2, []uint16{g.level(30, 5), 1})
	}

	// Garbage on port 502.
	j := g.open(560, junk, pumps)
	j.send(560.01, true, []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1})
	j.send(560.02, true, []byte{0, 2, 0, 9, 0, 6, 1, 3, 0, 0, 0, 1})
	j.close(560.05, false, packet.RST)
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames written.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a host running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
