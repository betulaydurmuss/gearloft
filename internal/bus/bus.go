// Package bus follows the Modbus TCP in a capture: it reassembles every
// TCP connection that carries it, pairs each request with its response,
// keeps a map of the coils and registers each device was asked for and
// told, and raises findings.
package bus

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/modbus"
	"github.com/betulaydurmuss/gearloft/internal/packet"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

// Options tune the analysis. Zero values take the defaults.
type Options struct {
	Policy *policy.Policy
	// Limits on what is kept.
	MaxConns, MaxDevices, MaxCells, MaxFindings, MaxEvents int
	// MaxSeconds bounds how many seconds of rates are kept.
	MaxSeconds int
	// Timeout is how long a request may wait before it counts as
	// unanswered.
	Timeout time.Duration
}

func (o Options) withDefaults() Options {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.MaxConns, 1<<16)
	def(&o.MaxDevices, 4096)
	def(&o.MaxCells, 200000)
	def(&o.MaxFindings, 2048)
	def(&o.MaxEvents, 400)
	def(&o.MaxSeconds, 4*3600)
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	return o
}

const (
	maxPending = 64
	// maxWrites is how many writes a device keeps for its timeline.
	maxWrites = 200
	// maxChanges is how many value changes a cell keeps.
	maxChanges = 32
)

type seg struct {
	seq  uint32
	data []byte
}

// dir is one direction of a connection.
type dir struct {
	next    uint32
	have    bool
	buf     []byte
	pending []seg
	lost    bool
	bytes   int
}

// add puts a segment in place and reports whether the stream grew.
func (d *dir) add(seq uint32, b []byte) bool {
	if d.lost || len(b) == 0 {
		return false
	}
	if !d.have {
		d.next, d.have = seq, true
	}
	grew := d.place(seq, b)
	for moved := grew; moved; {
		moved = false
		for i := 0; i < len(d.pending); i++ {
			p := d.pending[i]
			if int32(p.seq-d.next) <= 0 { //nolint:gosec // sequence arithmetic wraps on purpose
				d.pending = slices.Delete(d.pending, i, i+1)
				i--
				if d.place(p.seq, p.data) {
					moved = true
				}
			}
		}
	}
	return grew
}

func (d *dir) place(seq uint32, b []byte) bool {
	off := int32(seq - d.next) //nolint:gosec // sequence arithmetic wraps on purpose
	switch {
	case off < 0 && int(-off) >= len(b):
		return false
	case off < 0:
		b = b[-off:]
	case off > 0:
		if len(d.pending) >= maxPending {
			// A gap that does not close: the rest cannot be read.
			d.lost, d.pending, d.buf = true, nil, nil
			return false
		}
		d.pending = append(d.pending, seg{seq, slices.Clone(b)})
		return false
	}
	d.next += uint32(len(b)) //nolint:gosec // segments are small
	d.buf = append(d.buf, b...)
	return true
}

// conn is one TCP connection.
type conn struct {
	ends   [2]netip.AddrPort
	dirs   [2]dir
	client int // index into ends, -1 while unknown
	first  time.Time
	// closer is the side that sent the first FIN or RST, -1 if none.
	closer  int
	reset   bool
	ended   time.Time
	decided bool
	other   bool
	link    *link
}

// txn is one request and, once it came, its response.
type txn struct {
	at     time.Time
	req    modbus.Message
	resp   *modbus.Message
	respAt time.Time
	// dropped is set when a request with the same identifier replaced it.
	dropped bool
	note    string
}

// link is a TCP connection that carries Modbus.
type link struct {
	idx      int
	master   netip.Addr
	server   netip.AddrPort
	start    time.Time
	last     time.Time
	end      string
	endAt    time.Time
	oddPort  bool
	requests int
	writes   int
	excs     int
	orphans  int
	txns     []*txn
	omitted  int
	pending  map[uint16]*txn
	open     []*txn // every request still waiting or dropped
}

// write is one write to a device, for its timeline.
type write struct {
	at      time.Time
	master  netip.Addr
	table   string
	addr    uint16
	qty     uint16
	values  []int
	refused string
}

// cell is one coil or register of a device.
type cell struct {
	reads   int
	writes  int
	value   int // -1 while unknown
	lastAt  time.Time
	writers map[netip.Addr]int
	min     int
	max     int
	changes []time.Time
}

type devKey struct {
	server netip.AddrPort
	unit   uint8
}

func (k devKey) String() string { return k.server.String() + "/" + strconv.Itoa(int(k.unit)) }

// device is one unit behind one server address and port.
type device struct {
	key      devKey
	first    time.Time
	last     time.Time
	masters  map[netip.Addr]int
	requests int
	reads    int
	writes   int
	excs     map[uint8]int
	funcs    map[uint8]int
	cells    map[string]map[uint16]*cell
	ident    map[uint8]string
	history  []write
	secs     map[int64]int
	badAddr  map[netip.Addr]int
	diag     []*txn
}

// master is one host that sent requests.
type master struct {
	addr      netip.Addr
	first     time.Time
	last      time.Time
	requests  int
	writes    int
	excs      int
	funcs     map[uint8]int
	badFuncs  map[uint8]bool
	units     map[netip.AddrPort]map[uint8]bool
	writeSecs map[int64]int
	identify  int
	broadcast int
}

// Bus is the analysis of one capture.
type Bus struct {
	opts      Options
	limits    policy.Limits
	start     time.Time
	end       time.Time
	frames    int
	modbus    int
	bytes     int
	conns     map[[2]netip.AddrPort]*conn
	links     []*link
	devices   map[devKey]*device
	masters   map[netip.Addr]*master
	cells     int
	reqSecs   map[int64]int
	wrSecs    map[int64]int
	excSecs   map[int64]int
	malformed map[netip.Addr]int
	malAt     map[netip.Addr][2]time.Time
	dropped   int
}

// New returns an empty analysis.
func New(opt Options) *Bus {
	opt = opt.withDefaults()
	return &Bus{
		opts:      opt,
		limits:    opt.Policy.Limits(),
		conns:     map[[2]netip.AddrPort]*conn{},
		devices:   map[devKey]*device{},
		masters:   map[netip.Addr]*master{},
		reqSecs:   map[int64]int{},
		wrSecs:    map[int64]int{},
		excSecs:   map[int64]int{},
		malformed: map[netip.Addr]int{},
		malAt:     map[netip.Addr][2]time.Time{},
	}
}

func key(a, b netip.AddrPort) [2]netip.AddrPort {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return [2]netip.AddrPort{a, b}
}

func (b *Bus) modbusPort(p uint16) bool { return slices.Contains(b.limits.Ports, p) }

// Add reads one TCP segment.
func (b *Bus) Add(p packet.Packet, ts time.Time) {
	if b.start.IsZero() || ts.Before(b.start) {
		b.start = ts
	}
	if ts.After(b.end) {
		b.end = ts
	}
	b.frames++
	src := netip.AddrPortFrom(p.Src.Unmap(), p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst.Unmap(), p.DstPort)
	k := key(src, dst)
	c := b.conns[k]
	syn := p.Flags.Has(packet.SYN) && !p.Flags.Has(packet.ACK)
	if c != nil && syn && (c.link != nil || c.dirs[0].bytes+c.dirs[1].bytes > 0) {
		// The four-tuple is used again for a new connection.
		b.closeLink(c, ts)
		c = nil
	}
	if c == nil {
		if len(b.conns) >= b.opts.MaxConns {
			b.dropped++
			return
		}
		c = &conn{ends: k, client: -1, closer: -1, first: ts}
		b.conns[k] = c
	}
	i := 0
	if src != c.ends[0] {
		i = 1
	}
	d := &c.dirs[i]
	d.bytes += p.Len
	switch {
	case syn:
		c.client = i
		d.next, d.have = p.Seq+1, true
	case p.Flags.Has(packet.SYN | packet.ACK):
		d.next, d.have = p.Seq+1, true
		if c.client < 0 {
			c.client = 1 - i
		}
	}
	if p.Flags.Has(packet.RST) || p.Flags.Has(packet.FIN) {
		if c.closer < 0 {
			c.closer, c.ended = i, ts
		}
		c.reset = c.reset || p.Flags.Has(packet.RST)
	}
	if l := c.link; l != nil {
		l.last = ts
		b.modbus++
		b.bytes += p.Len
	}
	if c.other || len(p.Payload) == 0 {
		b.closed(c)
		return
	}
	if d.add(p.Seq, p.Payload) {
		b.read(c, i, ts)
	}
	b.closed(c)
}

// closed ends the link of a connection that has been closed.
func (b *Bus) closed(c *conn) {
	l := c.link
	if l == nil || l.end != "" || c.closer < 0 {
		return
	}
	who := "master"
	if c.closer != c.client {
		who = "device"
	}
	l.end, l.endAt = "closed by "+who, c.ended
	if c.reset {
		l.end = "reset by " + who
	}
}

func (b *Bus) closeLink(c *conn, ts time.Time) {
	if l := c.link; l != nil && l.end == "" {
		l.end, l.endAt = "replaced by a new connection", ts
	}
}

// read parses what a direction holds.
func (b *Bus) read(c *conn, i int, ts time.Time) {
	d := &c.dirs[i]
	if !c.decided {
		if c.client >= 0 && i != c.client {
			if len(d.buf) > 4096 {
				c.other, c.dirs = true, [2]dir{}
			}
			return
		}
		if len(d.buf) < modbus.HeaderLen+1 {
			return
		}
		if !modbus.Looks(d.buf) {
			c.other, c.dirs = true, [2]dir{}
			return
		}
		c.decided, c.client = true, i
		l := &link{idx: len(b.links) + 1, master: c.ends[i].Addr(), server: c.ends[1-i], start: c.first, last: ts, pending: map[uint16]*txn{}}
		l.oddPort = !b.modbusPort(l.server.Port())
		c.link = l
		b.links = append(b.links, l)
		b.modbus++
		b.bytes += d.bytes + c.dirs[1-i].bytes
	}
	l := c.link
	request := i == c.client
	for !d.lost && len(d.buf) > 0 {
		m, n, err := modbus.Parse(d.buf, request)
		if errors.Is(err, modbus.ErrShort) {
			break
		}
		if err != nil {
			b.bad(c, i, ts)
			return
		}
		d.buf = d.buf[n:]
		if request {
			b.request(l, m, ts)
		} else {
			b.response(l, m, ts)
		}
	}
	if len(d.buf) == 0 {
		d.buf = nil
	}
}

// bad counts an unreadable stream against the side that sent it.
func (b *Bus) bad(c *conn, i int, ts time.Time) {
	a := c.ends[i].Addr()
	b.malformed[a]++
	at, ok := b.malAt[a]
	if !ok {
		at[0] = ts
	}
	at[1] = ts
	b.malAt[a] = at
	c.dirs[i].lost, c.dirs[i].buf, c.dirs[i].pending = true, nil, nil
}

func sec(ts time.Time) int64 { return ts.Unix() }

func (b *Bus) count(m map[int64]int, ts time.Time) {
	if len(m) < b.opts.MaxSeconds || m[sec(ts)] > 0 {
		m[sec(ts)]++
	}
}

func (b *Bus) device(k devKey, ts time.Time) *device {
	dv := b.devices[k]
	if dv == nil {
		if len(b.devices) >= b.opts.MaxDevices {
			b.dropped++
			return nil
		}
		dv = &device{key: k, first: ts, masters: map[netip.Addr]int{}, excs: map[uint8]int{}, funcs: map[uint8]int{},
			cells: map[string]map[uint16]*cell{}, secs: map[int64]int{}, badAddr: map[netip.Addr]int{}}
		b.devices[k] = dv
	}
	dv.last = ts
	return dv
}

func (b *Bus) master(a netip.Addr, ts time.Time) *master {
	ms := b.masters[a]
	if ms == nil {
		ms = &master{addr: a, first: ts, funcs: map[uint8]int{}, badFuncs: map[uint8]bool{}, units: map[netip.AddrPort]map[uint8]bool{}, writeSecs: map[int64]int{}}
		b.masters[a] = ms
	}
	ms.last = ts
	return ms
}

// cell returns a coil or register of a device, nil once too many are kept.
func (b *Bus) cell(dv *device, table string, a uint16) *cell {
	t := dv.cells[table]
	if t == nil {
		t = map[uint16]*cell{}
		dv.cells[table] = t
	}
	c := t[a]
	if c == nil {
		if b.cells >= b.opts.MaxCells {
			return nil
		}
		b.cells++
		c = &cell{value: -1, writers: map[netip.Addr]int{}, min: -1, max: -1}
		t[a] = c
	}
	return c
}

func (b *Bus) request(l *link, m modbus.Message, ts time.Time) {
	l.requests++
	b.count(b.reqSecs, ts)
	t := &txn{at: ts, req: m}
	if len(l.txns) < b.opts.MaxEvents {
		l.txns = append(l.txns, t)
	} else {
		l.omitted++
	}
	if old := l.pending[m.TID]; old != nil {
		old.dropped = true
	}
	l.pending[m.TID] = t
	l.open = append(l.open, t)
	ms := b.master(l.master, ts)
	ms.requests++
	ms.funcs[m.Func]++
	if ms.units[l.server] == nil {
		ms.units[l.server] = map[uint8]bool{}
	}
	ms.units[l.server][m.Unit] = true
	dv := b.device(devKey{l.server, m.Unit}, ts)
	if dv == nil {
		return
	}
	dv.requests++
	dv.funcs[m.Func]++
	dv.masters[l.master]++
	b.count(dv.secs, ts)
	switch {
	case m.Func == modbus.Diagnostics && (m.Sub == modbus.DiagRestart || m.Sub == modbus.DiagListenOnly):
		dv.diag = append(dv.diag, t)
		t.note = modbus.DiagName(m.Sub)
	case m.Func == modbus.Encapsulated && m.Sub == 14:
		ms.identify++
	}
	if m.Func == modbus.ReadWriteRegisters || !modbus.Writes(m.Func) {
		dv.reads++
		ra, rq := m.Addr, m.Qty
		if m.Func == modbus.ReadWriteRegisters {
			ra, rq = m.ReadAddr, m.ReadQty
		}
		if tb := modbus.Table(m.Func); tb != "" {
			for j := 0; j < int(rq) && int(ra)+j <= 0xffff; j++ {
				if c := b.cell(dv, tb, ra+uint16(j)); c != nil { //nolint:gosec // bounded by the loop
					c.reads++
				}
			}
		}
		if m.Func != modbus.ReadWriteRegisters {
			return
		}
	}
	b.write(l, dv, ms, t, ts)
}

// write records what a write request asked for.
func (b *Bus) write(l *link, dv *device, ms *master, t *txn, ts time.Time) {
	m := t.req
	l.writes++
	dv.writes++
	ms.writes++
	b.count(b.wrSecs, ts)
	b.count(ms.writeSecs, ts)
	if m.Unit == 0 {
		ms.broadcast++
	}
	tb := modbus.Table(m.Func)
	w := write{at: ts, master: l.master, table: tb, addr: m.Addr, qty: m.Qty}
	for j := 0; j < int(m.Qty) && int(m.Addr)+j <= 0xffff; j++ {
		v := -1
		switch {
		case j < len(m.Values):
			v = int(m.Values[j])
		case j < len(m.Bits):
			v = 0
			if m.Bits[j] {
				v = 1
			}
		}
		if len(w.values) < 16 {
			w.values = append(w.values, v)
		}
		if tb == "" {
			continue
		}
		c := b.cell(dv, tb, m.Addr+uint16(j)) //nolint:gosec // bounded by the loop
		if c == nil {
			continue
		}
		c.writes++
		c.writers[l.master]++
		if v >= 0 {
			if c.value >= 0 && c.value != v {
				c.changes = append(c.changes, ts)
				if len(c.changes) > maxChanges {
					c.changes = c.changes[1:]
				}
			}
			c.value, c.lastAt = v, ts
			if c.min < 0 || v < c.min {
				c.min = v
			}
			if v > c.max {
				c.max = v
			}
		}
	}
	if tb == "" {
		// File records and the like have no table to show in a timeline.
		return
	}
	dv.history = append(dv.history, w)
	if len(dv.history) > maxWrites {
		dv.history = dv.history[1:]
	}
}

func (b *Bus) response(l *link, m modbus.Message, ts time.Time) {
	t := l.pending[m.TID]
	if t == nil || t.req.Unit != m.Unit {
		l.orphans++
		return
	}
	delete(l.pending, m.TID)
	t.resp, t.respAt = &m, ts
	dv := b.devices[devKey{l.server, m.Unit}]
	if m.Exception {
		l.excs++
		b.count(b.excSecs, ts)
		ms := b.master(l.master, ts)
		ms.excs++
		if m.Code == 1 {
			ms.badFuncs[t.req.Func] = true
		}
		if dv != nil {
			dv.excs[m.Code]++
			if m.Code == 2 {
				dv.badAddr[l.master]++
			}
			if modbus.Writes(t.req.Func) && t.req.Func != modbus.ReadWriteRegisters {
				for i := len(dv.history) - 1; i >= 0; i-- {
					if dv.history[i].at.Equal(t.at) && dv.history[i].addr == t.req.Addr {
						dv.history[i].refused = modbus.ExceptionName(m.Code)
						break
					}
				}
			}
		}
		return
	}
	if dv == nil {
		return
	}
	if t.req.Func == modbus.Encapsulated && m.Objects != nil {
		if dv.ident == nil {
			dv.ident = map[uint8]string{}
		}
		for id, v := range m.Objects {
			dv.ident[id] = v
		}
	}
	// Values read come back in the response.
	tb := modbus.Table(t.req.Func)
	ra := t.req.Addr
	if t.req.Func == modbus.ReadWriteRegisters {
		ra = t.req.ReadAddr
	}
	if modbus.Writes(t.req.Func) && t.req.Func != modbus.ReadWriteRegisters || tb == "" {
		return
	}
	n := int(t.req.Qty)
	if t.req.Func == modbus.ReadWriteRegisters {
		n = int(t.req.ReadQty)
	}
	for j := 0; j < n && int(ra)+j <= 0xffff; j++ {
		v := -1
		switch {
		case j < len(m.Values):
			v = int(m.Values[j])
		case j < len(m.Bits):
			v = 0
			if m.Bits[j] {
				v = 1
			}
		}
		if v < 0 {
			break
		}
		if t := dv.cells[tb]; t != nil {
			if c := t[ra+uint16(j)]; c != nil { //nolint:gosec // bounded by the loop
				c.value, c.lastAt = v, ts
			}
		}
	}
}

// unanswered reports whether a request never got its response.
func (b *Bus) unanswered(l *link, t *txn) bool {
	if t.resp != nil {
		return false
	}
	if t.req.Unit == 0 && modbus.Writes(t.req.Func) {
		// Nothing answers a broadcast.
		return false
	}
	if t.dropped || l.end != "" {
		return true
	}
	return b.end.Sub(t.at) > b.opts.Timeout
}
