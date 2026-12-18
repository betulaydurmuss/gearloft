package bus

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/modbus"
)

// Finding is one thing worth a look.
type Finding struct {
	Code    string   `json:"code"`
	Level   string   `json:"level"`
	Title   string   `json:"title"`
	Kind    string   `json:"kind"`
	Subject string   `json:"subject"`
	Detail  string   `json:"detail"`
	Hosts   []string `json:"hosts"`
	// Devices names the devices a finding about a master touched.
	Devices []string  `json:"devices,omitempty"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Summary is the capture in numbers.
type Summary struct {
	Start        time.Time      `json:"start"`
	End          time.Time      `json:"end"`
	Duration     float64        `json:"duration"`
	Frames       int            `json:"frames"`
	ModbusFrames int            `json:"modbusFrames"`
	Bytes        int            `json:"bytes"`
	Connections  int            `json:"connections"`
	Masters      int            `json:"masters"`
	Devices      int            `json:"devices"`
	Servers      int            `json:"servers"`
	Requests     int            `json:"requests"`
	Writes       int            `json:"writes"`
	Exceptions   int            `json:"exceptions"`
	Unanswered   int            `json:"unanswered"`
	Functions    map[string]int `json:"functions"`
	Malformed    int            `json:"malformed"`
	Dropped      int            `json:"dropped"`
	Networks     []string       `json:"networks"`
	Bad          int            `json:"bad"`
	Warn         int            `json:"warn"`
	Info         int            `json:"info"`
}

// Connection is one TCP connection that carried Modbus.
type Connection struct {
	ID         string    `json:"id"`
	Master     string    `json:"master"`
	Server     string    `json:"server"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Duration   float64   `json:"duration"`
	Requests   int       `json:"requests"`
	Writes     int       `json:"writes"`
	Exceptions int       `json:"exceptions"`
	Unanswered int       `json:"unanswered"`
	Units      []int     `json:"units"`
	Ended      string    `json:"ended"`
	OddPort    bool      `json:"oddPort,omitempty"`
	Worst      string    `json:"worst"`
}

// Transaction is one request with its response.
type Transaction struct {
	At       time.Time `json:"at"`
	TID      int       `json:"tid"`
	Unit     int       `json:"unit"`
	Func     int       `json:"func"`
	Name     string    `json:"name"`
	Write    bool      `json:"write,omitempty"`
	Table    string    `json:"table,omitempty"`
	Addr     int       `json:"addr"`
	Qty      int       `json:"qty"`
	Values   []int     `json:"values,omitempty"`
	Answer   string    `json:"answer"`
	Answered bool      `json:"answered"`
	RTT      float64   `json:"rtt"`
	Note     string    `json:"note,omitempty"`
}

// ConnectionDetail is one connection in full.
type ConnectionDetail struct {
	Connection
	Orphans      int           `json:"orphans"`
	Transactions []Transaction `json:"transactions"`
	Omitted      int           `json:"omitted"`
	Findings     []Finding     `json:"findings"`
}

// Device is one unit behind one server.
type Device struct {
	Key        string         `json:"key"`
	Server     string         `json:"server"`
	Unit       int            `json:"unit"`
	Label      string         `json:"label,omitempty"`
	Local      bool           `json:"local"`
	Masters    []string       `json:"masters"`
	Requests   int            `json:"requests"`
	Reads      int            `json:"reads"`
	Writes     int            `json:"writes"`
	Exceptions int            `json:"exceptions"`
	Unanswered int            `json:"unanswered"`
	Tables     map[string]int `json:"tables"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Worst      string         `json:"worst"`
}

// Cell is one coil or register.
type Cell struct {
	Table   string    `json:"table"`
	Addr    int       `json:"addr"`
	Reads   int       `json:"reads"`
	Writes  int       `json:"writes"`
	Value   int       `json:"value"`
	Min     int       `json:"min"`
	Max     int       `json:"max"`
	Writers []string  `json:"writers"`
	Changes int       `json:"changes"`
	LastAt  time.Time `json:"lastAt"`
	Flag    string    `json:"flag,omitempty"`
}

// Write is one write in a device's timeline.
type Write struct {
	At      time.Time `json:"at"`
	Master  string    `json:"master"`
	Table   string    `json:"table"`
	Addr    int       `json:"addr"`
	Qty     int       `json:"qty"`
	Values  []int     `json:"values"`
	Refused string    `json:"refused,omitempty"`
	Flag    string    `json:"flag,omitempty"`
}

// Use is how much one thing was used by another.
type Use struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// Series counts something over the capture.
type Series struct {
	Start  time.Time `json:"start"`
	Step   float64   `json:"step"`
	Counts []int     `json:"counts"`
}

// DeviceDetail is one device in full.
type DeviceDetail struct {
	Device
	Identity     map[string]string `json:"identity"`
	Functions    []Use             `json:"functions"`
	ExceptionsBy []Use             `json:"exceptionsBy"`
	MasterUses   []Use             `json:"masterUses"`
	Cells        []Cell            `json:"cells"`
	CellsOmitted int               `json:"cellsOmitted"`
	History      []Write           `json:"history"`
	Series       Series            `json:"series"`
	Findings     []Finding         `json:"findings"`
}

// Master is one host that sent requests.
type Master struct {
	Addr       string    `json:"addr"`
	Local      bool      `json:"local"`
	Known      bool      `json:"known"`
	Devices    []string  `json:"devices"`
	Requests   int       `json:"requests"`
	Writes     int       `json:"writes"`
	Exceptions int       `json:"exceptions"`
	Functions  []string  `json:"functions"`
	Peak       int       `json:"peak"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Worst      string    `json:"worst"`
}

// MasterDetail is one master in full.
type MasterDetail struct {
	Master
	DeviceUses []Use        `json:"deviceUses"`
	FuncUses   []Use        `json:"funcUses"`
	Series     Series       `json:"series"`
	Recent     []Connection `json:"recent"`
	Findings   []Finding    `json:"findings"`
}

// Activity counts requests, writes and exceptions over the capture.
type Activity struct {
	Start      time.Time `json:"start"`
	Step       float64   `json:"step"`
	Requests   []int     `json:"requests"`
	Writes     []int     `json:"writes"`
	Exceptions []int     `json:"exceptions"`
}

const (
	maxRecent     = 200
	maxCellsShown = 4000
)

var docNets = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}

// networks are the policy's networks, or else the /24 (or /64) of the
// masters and devices, leaving out documentation ranges other than the
// one most hosts sit in.
func (b *Bus) networks() []netip.Prefix {
	if p := b.opts.Policy; p != nil && len(p.Networks) > 0 {
		return p.Networks
	}
	counts := map[netip.Prefix]int{}
	add := func(a netip.Addr) {
		bits := 24
		if a.Is6() {
			bits = 64
		}
		pr, _ := a.Prefix(bits)
		counts[pr]++
	}
	for a := range b.masters {
		add(a)
	}
	for k := range b.devices {
		add(k.server.Addr())
	}
	out := slices.Collect(maps.Keys(counts))
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		if c := cmp.Compare(counts[y], counts[x]); c != 0 {
			return c
		}
		return x.Addr().Compare(y.Addr())
	})
	if len(out) > 1 {
		keep := out[:1]
		for _, pr := range out[1:] {
			if !slices.ContainsFunc(docNets, func(d netip.Prefix) bool { return d.Overlaps(pr) }) {
				keep = append(keep, pr)
			}
		}
		out = keep
	}
	return out
}

func local(nets []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (l *link) id() string { return "c" + strconv.Itoa(l.idx) }

func (l *link) endTime() time.Time {
	if !l.endAt.IsZero() {
		return l.endAt
	}
	return l.last
}

func (l *link) ended() string {
	if l.end == "" {
		return "open"
	}
	return l.end
}

// Summary returns the capture in numbers.
func (b *Bus) Summary() Summary {
	s := Summary{Start: b.start, End: b.end, Frames: b.frames, ModbusFrames: b.modbus, Bytes: b.bytes, Connections: len(b.links),
		Masters: len(b.masters), Devices: len(b.devices), Functions: map[string]int{}, Dropped: b.dropped, Networks: []string{}}
	if !b.start.IsZero() {
		s.Duration = b.end.Sub(b.start).Seconds()
	}
	servers := map[netip.AddrPort]bool{}
	for k := range b.devices {
		servers[k.server] = true
	}
	s.Servers = len(servers)
	for _, l := range b.links {
		s.Requests += l.requests
		s.Writes += l.writes
		s.Exceptions += l.excs
		for _, t := range l.open {
			if b.unanswered(l, t) {
				s.Unanswered++
			}
		}
	}
	for _, dv := range b.devices {
		for f, n := range dv.funcs {
			s.Functions[modbus.FuncName(f)] += n
		}
	}
	for _, n := range b.malformed {
		s.Malformed += n
	}
	for _, p := range b.networks() {
		s.Networks = append(s.Networks, p.String())
	}
	for _, f := range b.derive() {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		case Info:
			s.Info++
		}
	}
	return s
}

func worstOf(fs []Finding, kind string) map[string]string {
	w := map[string]string{}
	for _, f := range fs {
		if f.Kind == kind && Rank(f.Level) > Rank(w[f.Subject]) {
			w[f.Subject] = f.Level
		}
	}
	return w
}

// worstFor is the worst finding about any of the subjects given.
func worstFor(fs []Finding, subjects ...string) string {
	w := ""
	for _, f := range fs {
		if slices.Contains(subjects, f.Subject) && Rank(f.Level) > Rank(w) {
			w = f.Level
		}
	}
	return w
}

func (b *Bus) linkUnits(l *link) []int {
	seen := map[int]bool{}
	for _, t := range l.txns {
		seen[int(t.req.Unit)] = true
	}
	out := slices.Sorted(maps.Keys(seen))
	if out == nil {
		out = []int{}
	}
	return out
}

func (b *Bus) connection(l *link, fs []Finding) Connection {
	c := Connection{ID: l.id(), Master: l.master.String(), Server: l.server.String(), Start: l.start, End: l.endTime(),
		Duration: l.endTime().Sub(l.start).Seconds(), Requests: l.requests, Writes: l.writes, Exceptions: l.excs,
		Units: b.linkUnits(l), Ended: l.ended(), OddPort: l.oddPort}
	for _, t := range l.open {
		if b.unanswered(l, t) {
			c.Unanswered++
		}
	}
	subjects := []string{c.Master, c.Server}
	for _, u := range c.Units {
		subjects = append(subjects, c.Server+"/"+strconv.Itoa(u))
	}
	c.Worst = worstFor(fs, subjects...)
	return c
}

// Connections lists every connection that carried Modbus.
func (b *Bus) Connections() []Connection {
	fs := b.derive()
	out := make([]Connection, 0, len(b.links))
	for _, l := range b.links {
		out = append(out, b.connection(l, fs))
	}
	return out
}

func (b *Bus) findLink(id string) *link {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "c"))
	if err != nil || !strings.HasPrefix(id, "c") || n < 1 || n > len(b.links) {
		return nil
	}
	return b.links[n-1]
}

func values(m modbus.Message) []int {
	var out []int
	for _, v := range m.Values {
		if len(out) == 16 {
			break
		}
		out = append(out, int(v))
	}
	for _, x := range m.Bits {
		if len(out) == 16 || len(out) >= int(max(m.Qty, 1)) && m.Qty > 0 {
			break
		}
		v := 0
		if x {
			v = 1
		}
		out = append(out, v)
	}
	return out
}

func (b *Bus) transaction(l *link, t *txn) Transaction {
	m := t.req
	x := Transaction{At: t.at, TID: int(m.TID), Unit: int(m.Unit), Func: int(m.Func), Name: modbus.FuncName(m.Func),
		Write: modbus.Writes(m.Func), Table: modbus.Table(m.Func), Addr: int(m.Addr), Qty: int(m.Qty), Note: t.note}
	if x.Write {
		x.Values = values(m)
	} else if m.Func == modbus.Diagnostics {
		x.Note = modbus.DiagName(m.Sub)
	}
	switch {
	case t.resp == nil && b.unanswered(l, t):
		x.Answer = "no answer"
	case t.resp == nil:
		x.Answer = "waiting"
	case t.resp.Exception:
		x.Answered, x.Answer = true, modbus.ExceptionName(t.resp.Code)
		x.RTT = t.respAt.Sub(t.at).Seconds()
	default:
		x.Answered, x.Answer = true, "ok"
		x.RTT = t.respAt.Sub(t.at).Seconds()
		if !x.Write {
			x.Values = values(*t.resp)
			if len(x.Values) > x.Qty && x.Qty > 0 {
				x.Values = x.Values[:x.Qty]
			}
		}
	}
	if m.Func == modbus.ReadWriteRegisters {
		x.Values = values(m)
	}
	return x
}

// Connection returns one connection in full.
func (b *Bus) Connection(id string) (ConnectionDetail, bool) {
	l := b.findLink(id)
	if l == nil {
		return ConnectionDetail{}, false
	}
	fs := b.derive()
	c := b.connection(l, fs)
	d := ConnectionDetail{Connection: c, Orphans: l.orphans, Transactions: []Transaction{}, Omitted: l.omitted, Findings: []Finding{}}
	for _, t := range l.txns {
		d.Transactions = append(d.Transactions, b.transaction(l, t))
	}
	for _, f := range fs {
		if f.Subject == c.Master || f.Subject == c.Server || strings.HasPrefix(f.Subject, c.Server+"/") && slices.ContainsFunc(c.Units, func(u int) bool { return f.Subject == c.Server+"/"+strconv.Itoa(u) }) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func label(ident map[uint8]string) string {
	var parts []string
	for _, id := range []uint8{0, 1, 2} {
		if v := ident[id]; v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func (b *Bus) deviceView(dv *device, nets []netip.Prefix, fs []Finding) Device {
	v := Device{Key: dv.key.String(), Server: dv.key.server.String(), Unit: int(dv.key.unit), Label: label(dv.ident),
		Local: local(nets, dv.key.server.Addr()), Requests: dv.requests, Reads: dv.reads, Writes: dv.writes,
		Tables: map[string]int{}, First: dv.first, Last: dv.last}
	for a := range dv.masters {
		v.Masters = append(v.Masters, a.String())
	}
	v.Masters = sortAddrs(v.Masters)
	for _, n := range dv.excs {
		v.Exceptions += n
	}
	for t, cs := range dv.cells {
		v.Tables[t] = len(cs)
	}
	for _, l := range b.links {
		if l.server != dv.key.server {
			continue
		}
		for _, t := range l.open {
			if t.req.Unit == dv.key.unit && b.unanswered(l, t) {
				v.Unanswered++
			}
		}
	}
	v.Worst = worstFor(fs, v.Key, v.Server)
	return v
}

func sortAddrs(xs []string) []string {
	slices.SortFunc(xs, func(a, b string) int {
		x, err1 := netip.ParseAddr(a)
		y, err2 := netip.ParseAddr(b)
		if err1 == nil && err2 == nil {
			return x.Compare(y)
		}
		return cmp.Compare(a, b)
	})
	if xs == nil {
		return []string{}
	}
	return xs
}

func (b *Bus) sortedDevices() []*device {
	out := slices.Collect(maps.Values(b.devices))
	slices.SortFunc(out, func(x, y *device) int {
		if c := x.key.server.Compare(y.key.server); c != 0 {
			return c
		}
		return cmp.Compare(x.key.unit, y.key.unit)
	})
	return out
}

// Devices lists every device that was sent a request.
func (b *Bus) Devices() []Device {
	fs := b.derive()
	nets := b.networks()
	out := []Device{}
	for _, dv := range b.sortedDevices() {
		out = append(out, b.deviceView(dv, nets, fs))
	}
	return out
}

func parseDevKey(s string) (devKey, bool) {
	i := strings.LastIndex(s, "/")
	if i < 0 {
		return devKey{}, false
	}
	ap, err := netip.ParseAddrPort(s[:i])
	u, err2 := strconv.ParseUint(s[i+1:], 10, 8)
	if err != nil || err2 != nil {
		return devKey{}, false
	}
	return devKey{netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), uint8(u)}, true
}

func uses[K comparable](m map[K]int, name func(K) string) []Use {
	out := []Use{}
	for k, n := range m {
		out = append(out, Use{name(k), n})
	}
	slices.SortFunc(out, func(a, b Use) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return out
}

// Device returns one device in full, by "address:port/unit".
func (b *Bus) Device(k string) (DeviceDetail, bool) {
	key, ok := parseDevKey(k)
	dv := b.devices[key]
	if !ok || dv == nil {
		return DeviceDetail{}, false
	}
	fs := b.derive()
	d := DeviceDetail{Device: b.deviceView(dv, b.networks(), fs), Identity: map[string]string{}, Cells: []Cell{}, History: []Write{},
		Series: b.series(dv.secs), Findings: []Finding{}}
	for id, v := range dv.ident {
		d.Identity[modbus.ObjectName(id)] = v
	}
	d.Functions = uses(dv.funcs, modbus.FuncName)
	d.ExceptionsBy = uses(dv.excs, modbus.ExceptionName)
	d.MasterUses = uses(dv.masters, netip.Addr.String)
	pol := b.opts.Policy
	for _, tb := range []string{modbus.Coils, modbus.Discrete, modbus.Holding, modbus.Input} {
		for _, a := range slices.Sorted(maps.Keys(dv.cells[tb])) {
			if len(d.Cells) >= maxCellsShown {
				d.CellsOmitted++
				continue
			}
			c := dv.cells[tb][a]
			v := Cell{Table: tb, Addr: int(a), Reads: c.reads, Writes: c.writes, Value: c.value, Min: c.min, Max: c.max,
				Changes: len(c.changes), LastAt: c.lastAt, Writers: []string{}}
			for w := range c.writers {
				v.Writers = append(v.Writers, w.String())
			}
			v.Writers = sortAddrs(v.Writers)
			for w := range c.writers {
				if ok, _ := pol.MayWrite(dv.key.server, dv.key.unit, tb, a, 1, w); !ok {
					v.Flag = "written by a master the policy does not allow"
				}
			}
			if r, ok := pol.RangeFor(dv.key.server, dv.key.unit, a); ok && tb == modbus.Holding && c.max >= 0 && (c.min < r.Min || c.max > r.Max) {
				v.Flag = fmt.Sprintf("written outside %d to %d", r.Min, r.Max)
			}
			d.Cells = append(d.Cells, v)
		}
	}
	for i := len(dv.history) - 1; i >= 0; i-- {
		w := dv.history[i]
		x := Write{At: w.at, Master: w.master.String(), Table: w.table, Addr: int(w.addr), Qty: int(w.qty), Values: w.values, Refused: w.refused}
		if x.Values == nil {
			x.Values = []int{}
		}
		if ok, _ := pol.MayWrite(dv.key.server, dv.key.unit, w.table, w.addr, int(w.qty), w.master); !ok {
			x.Flag = "not allowed by the policy"
		} else if w.table == modbus.Holding {
			for j, v := range w.values {
				if r, ok := pol.RangeFor(dv.key.server, dv.key.unit, w.addr+uint16(j)); ok && v >= 0 && (v < r.Min || v > r.Max) { //nolint:gosec // small
					x.Flag = fmt.Sprintf("outside %d to %d", r.Min, r.Max)
				}
			}
		}
		d.History = append(d.History, x)
	}
	for _, f := range fs {
		if f.Subject == d.Key || f.Subject == d.Server || slices.Contains(f.Devices, d.Key) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func peak(m map[int64]int) int {
	p := 0
	for _, n := range m {
		p = max(p, n)
	}
	return p
}

func (b *Bus) masterView(ms *master, nets []netip.Prefix, worst map[string]string) Master {
	v := Master{Addr: ms.addr.String(), Local: local(nets, ms.addr), Known: b.opts.Policy.KnownMaster(ms.addr), Requests: ms.requests,
		Writes: ms.writes, Exceptions: ms.excs, Peak: peak(ms.writeSecs), First: ms.first, Last: ms.last, Worst: worst[ms.addr.String()], Devices: []string{}}
	for server, units := range ms.units {
		for u := range units {
			v.Devices = append(v.Devices, devKey{server, u}.String())
		}
	}
	slices.SortFunc(v.Devices, compareKeys)
	for _, f := range slices.Sorted(maps.Keys(ms.funcs)) {
		v.Functions = append(v.Functions, modbus.FuncName(f))
	}
	if v.Functions == nil {
		v.Functions = []string{}
	}
	return v
}

// compareKeys orders device keys by server, then by unit.
func compareKeys(x, y string) int {
	a, ok1 := parseDevKey(x)
	b, ok2 := parseDevKey(y)
	if !ok1 || !ok2 {
		return cmp.Compare(x, y)
	}
	if c := a.server.Compare(b.server); c != 0 {
		return c
	}
	return cmp.Compare(a.unit, b.unit)
}

func (b *Bus) sortedMasters() []*master {
	out := slices.Collect(maps.Values(b.masters))
	slices.SortFunc(out, func(x, y *master) int { return x.addr.Compare(y.addr) })
	return out
}

// Masters lists every host that sent requests.
func (b *Bus) Masters() []Master {
	worst := worstOf(b.derive(), KindMaster)
	nets := b.networks()
	out := []Master{}
	for _, ms := range b.sortedMasters() {
		out = append(out, b.masterView(ms, nets, worst))
	}
	return out
}

// Master returns one master in full.
func (b *Bus) Master(a netip.Addr) (MasterDetail, bool) {
	ms := b.masters[a.Unmap()]
	if ms == nil {
		return MasterDetail{}, false
	}
	fs := b.derive()
	d := MasterDetail{Master: b.masterView(ms, b.networks(), worstOf(fs, KindMaster)), Series: b.series(ms.writeSecs), Recent: []Connection{}, Findings: []Finding{}}
	dm := map[string]int{}
	for _, dv := range b.devices {
		if n := dv.masters[ms.addr]; n > 0 {
			dm[dv.key.String()] = n
		}
	}
	d.DeviceUses = uses(dm, func(s string) string { return s })
	slices.SortStableFunc(d.DeviceUses, func(x, y Use) int {
		if c := cmp.Compare(y.Count, x.Count); c != 0 {
			return c
		}
		return compareKeys(x.Key, y.Key)
	})
	d.FuncUses = uses(ms.funcs, modbus.FuncName)
	for i := len(b.links) - 1; i >= 0 && len(d.Recent) < maxRecent; i-- {
		if b.links[i].master == ms.addr {
			d.Recent = append(d.Recent, b.connection(b.links[i], fs))
		}
	}
	for _, f := range fs {
		if f.Kind == KindMaster && f.Subject == d.Addr || slices.Contains(f.Hosts, d.Addr) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// series turns counts by second into at most 600 buckets over the capture.
func (b *Bus) series(m map[int64]int) Series {
	s := Series{Start: b.start, Step: 1, Counts: []int{}}
	if b.start.IsZero() {
		return s
	}
	total := b.end.Sub(b.start).Seconds() + 1
	for total/s.Step > 600 {
		s.Step *= 2
	}
	s.Counts = make([]int, int(total/s.Step)+1)
	base := b.start.Unix()
	for sec, n := range m {
		i := int(float64(sec-base) / s.Step)
		if i >= 0 && i < len(s.Counts) {
			s.Counts[i] += n
		}
	}
	return s
}

// Activity counts requests, writes and exceptions over the capture.
func (b *Bus) Activity() Activity {
	r := b.series(b.reqSecs)
	return Activity{Start: r.Start, Step: r.Step, Requests: r.Counts, Writes: b.series(b.wrSecs).Counts, Exceptions: b.series(b.excSecs).Counts}
}

// Findings lists everything worth a look, worst first.
func (b *Bus) Findings() []Finding { return b.derive() }

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "s") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}

func sortedSet(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		return []string{}
	}
	return out
}

func span(ts []time.Time) (time.Time, time.Time) {
	if len(ts) == 0 {
		return time.Time{}, time.Time{}
	}
	return slices.MinFunc(ts, time.Time.Compare), slices.MaxFunc(ts, time.Time.Compare)
}

// derive raises the findings.
func (b *Bus) derive() []Finding {
	var out []Finding
	add := func(code, kind, subject, detail string, hosts []string, n int, first, last time.Time) *Finding {
		if len(out) >= b.opts.MaxFindings {
			return nil
		}
		c := CheckFor(code)
		if hosts == nil {
			hosts = []string{}
		}
		out = append(out, Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Detail: detail,
			Hosts: hosts, Count: n, First: first, Last: last})
		return &out[len(out)-1]
	}
	pol := b.opts.Policy
	nets := b.networks()

	// Writes against the policy, by master; values out of range, by
	// register.
	type wrong struct {
		n       int
		devices []string
		rules   []string
		at      []time.Time
	}
	bad := map[netip.Addr]*wrong{}
	type outside struct {
		n      int
		values []int
		by     []string
		at     []time.Time
		r      string
	}
	ranges := map[string]*outside{}
	var rangeOrder []string
	for _, l := range b.links {
		for _, t := range l.txns {
			m := t.req
			if !modbus.Writes(m.Func) || pol == nil {
				continue
			}
			tb := modbus.Table(m.Func)
			if ok, rules := pol.MayWrite(l.server, m.Unit, tb, m.Addr, int(m.Qty), l.master); !ok {
				w := bad[l.master]
				if w == nil {
					w = &wrong{}
					bad[l.master] = w
				}
				w.n++
				w.devices = append(w.devices, devKey{l.server, m.Unit}.String())
				w.rules = append(w.rules, rules...)
				w.at = append(w.at, t.at)
			}
			if tb != modbus.Holding {
				continue
			}
			for j, v := range m.Values {
				a := m.Addr + uint16(j) //nolint:gosec // small
				r, ok := pol.RangeFor(l.server, m.Unit, a)
				if !ok || int(v) >= r.Min && int(v) <= r.Max {
					continue
				}
				k := fmt.Sprintf("%s holding %d", devKey{l.server, m.Unit}, a)
				o := ranges[k]
				if o == nil {
					o = &outside{r: fmt.Sprintf("%d to %d", r.Min, r.Max)}
					if r.Label != "" {
						o.r += " (" + r.Label + ")"
					}
					ranges[k] = o
					rangeOrder = append(rangeOrder, k)
				}
				o.n++
				o.values = append(o.values, int(v))
				o.by = append(o.by, l.master.String())
				o.at = append(o.at, t.at)
			}
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(bad), netip.Addr.Compare) {
		w := bad[a]
		first, last := span(w.at)
		if f := add("unauthorized-write", KindMaster, a.String(), fmt.Sprintf("made %s to %s against the writer rules for %s",
			plural(w.n, "write"), list(sortedSet(w.devices), 3), list(sortedSet(w.rules), 2)), []string{a.String()}, w.n, first, last); f != nil {
			f.Devices = sortedSet(w.devices)
		}
	}
	for _, k := range rangeOrder {
		o := ranges[k]
		first, last := span(o.at)
		vs := make([]string, 0, len(o.values))
		for _, v := range o.values {
			vs = append(vs, strconv.Itoa(v))
		}
		dk, _, _ := strings.Cut(k, " ")
		if f := add("setpoint-out-of-range", KindDevice, dk, fmt.Sprintf("holding register %s was written %s, outside %s, by %s",
			strings.TrimPrefix(k, dk+" holding "), list(sortedSet(vs), 3), o.r, list(sortedSet(o.by), 2)), sortedSet(o.by), o.n, first, last); f != nil {
			f.Devices = []string{dk}
		}
	}

	// Devices: diagnostics, exceptions, silence, identification.
	for _, dv := range b.sortedDevices() {
		k := dv.key.String()
		if len(dv.diag) > 0 && !b.limits.AllowDiagnostics {
			var at []time.Time
			var what, by []string
			for _, t := range dv.diag {
				at = append(at, t.at)
				what = append(what, t.note)
			}
			for _, l := range b.links {
				for _, t := range dv.diag {
					if slices.Contains(l.txns, t) {
						by = append(by, l.master.String())
					}
				}
			}
			first, last := span(at)
			add("diagnostic-control", KindDevice, k, fmt.Sprintf("was sent %s (%s) by %s", plural(len(dv.diag), "diagnostics request"), list(sortedSet(what), 2), list(sortedSet(by), 2)),
				sortedSet(by), len(dv.diag), first, last)
		}
		excs := 0
		for _, n := range dv.excs {
			excs += n
		}
		if dv.requests >= 20 && excs*10 >= dv.requests {
			var names []string
			for c := range dv.excs {
				names = append(names, modbus.ExceptionName(c))
			}
			add("exception-rate", KindDevice, k, fmt.Sprintf("refused %d of %s (%s)", excs, plural(dv.requests, "request"), list(sortedSet(names), 3)),
				nil, excs, dv.first, dv.last)
		}
		var lost []time.Time
		for _, l := range b.links {
			if l.server != dv.key.server {
				continue
			}
			for _, t := range l.open {
				if t.req.Unit == dv.key.unit && b.unanswered(l, t) {
					lost = append(lost, t.at)
				}
			}
		}
		if len(lost) >= 3 {
			first, last := span(lost)
			add("no-response", KindDevice, k, fmt.Sprintf("left %s unanswered", plural(len(lost), "request")), nil, len(lost), first, last)
		}
	}

	// Masters.
	for _, ms := range b.sortedMasters() {
		a := ms.addr.String()
		hosts := []string{a}
		known := true
		why := ""
		switch {
		case pol != nil && len(pol.Masters) > 0:
			known, why = pol.KnownMaster(ms.addr), "is not among the policy's masters"
		case pol != nil && len(pol.Networks) > 0:
			known, why = local(nets, ms.addr), "is outside the policy's networks"
		}
		if !known {
			add("unknown-master", KindMaster, a, fmt.Sprintf("%s and sent %s to %s", why, plural(ms.requests, "request"), list(b.masterView(ms, nets, nil).Devices, 3)),
				hosts, ms.requests, ms.first, ms.last)
		}
		if len(ms.badFuncs) >= 3 {
			var fs []string
			for f := range ms.badFuncs {
				fs = append(fs, strconv.Itoa(int(f)))
			}
			slices.SortFunc(fs, func(x, y string) int { a, _ := strconv.Atoi(x); b, _ := strconv.Atoi(y); return cmp.Compare(a, b) })
			add("function-scan", KindMaster, a, fmt.Sprintf("was told 'illegal function' for %s: %s", plural(len(ms.badFuncs), "function code"), list(fs, 8)),
				hosts, len(ms.badFuncs), ms.first, ms.last)
		}
		for _, server := range slices.SortedFunc(maps.Keys(ms.units), netip.AddrPort.Compare) {
			if n := len(ms.units[server]); n >= 8 {
				add("unit-scan", KindMaster, a, fmt.Sprintf("addressed %s on %s", plural(n, "unit"), server), hosts, n, ms.first, ms.last)
			}
		}
		for _, dv := range b.sortedDevices() {
			if n := dv.badAddr[ms.addr]; n >= 10 {
				if f := add("address-sweep", KindMaster, a, fmt.Sprintf("was told 'illegal data address' %s by %s", plural(n, "time"), dv.key), hosts, n, ms.first, ms.last); f != nil {
					f.Devices = []string{dv.key.String()}
				}
			}
		}
		if p := peak(ms.writeSecs); p > b.limits.MaxRate {
			over := 0
			var worst int64
			for s, n := range ms.writeSecs {
				if n > b.limits.MaxRate {
					over++
				}
				if n == p && (worst == 0 || s < worst) {
					worst = s
				}
			}
			at := time.Unix(worst, 0).UTC()
			add("write-flood", KindMaster, a, fmt.Sprintf("wrote %d times in one second, over the limit of %d, in %s", p, b.limits.MaxRate, plural(over, "second")),
				hosts, over, at, at.Add(time.Second))
		}
		if ms.broadcast > 0 {
			add("broadcast-write", KindMaster, a, fmt.Sprintf("wrote to unit 0, every device behind a gateway, %s", plural(ms.broadcast, "time")), hosts, ms.broadcast, ms.first, ms.last)
		}
		if ms.identify > 0 {
			add("device-identification", KindMaster, a, fmt.Sprintf("read the identification of devices %s", plural(ms.identify, "time")), hosts, ms.identify, ms.first, ms.last)
		}
	}

	// Coils switched back and forth.
	for _, dv := range b.sortedDevices() {
		for _, a := range slices.Sorted(maps.Keys(dv.cells[modbus.Coils])) {
			c := dv.cells[modbus.Coils][a]
			best, at := 0, 0
			for i := range c.changes {
				j := i
				for j < len(c.changes) && c.changes[j].Sub(c.changes[i]) <= 10*time.Second {
					j++
				}
				if j-i > best {
					best, at = j-i, i
				}
			}
			if best >= 6 {
				var by []string
				for w := range c.writers {
					by = append(by, w.String())
				}
				first := c.changes[at]
				add("rapid-toggle", KindDevice, dv.key.String(), fmt.Sprintf("coil %d changed %s within 10 seconds, written by %s", a, plural(best, "time"), list(sortAddrs(by), 2)),
					sortAddrs(by), best, first, c.changes[at+best-1])
			}
		}
	}

	// Servers on unexpected ports, and unreadable streams.
	odd := map[netip.AddrPort][]*link{}
	for _, l := range b.links {
		if l.oddPort {
			odd[l.server] = append(odd[l.server], l)
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(odd), netip.AddrPort.Compare) {
		ls := odd[s]
		var by []string
		for _, l := range ls {
			by = append(by, l.master.String())
		}
		add("odd-port", KindServer, s.String(), fmt.Sprintf("carried Modbus on port %d in %s from %s", s.Port(), plural(len(ls), "connection"), list(sortAddrs(sortedSet(by)), 3)),
			sortAddrs(sortedSet(by)), len(ls), ls[0].start, ls[len(ls)-1].endTime())
	}
	for _, a := range slices.SortedFunc(maps.Keys(b.malformed), netip.Addr.Compare) {
		at := b.malAt[a]
		add("malformed", KindHost, a.String(), fmt.Sprintf("sent %s that could not be read as Modbus TCP", plural(b.malformed[a], "stream")), nil, b.malformed[a], at[0], at[1])
	}

	order := map[string]int{}
	for i, c := range Checks {
		order[c.Code] = i
	}
	slices.SortStableFunc(out, func(x, y Finding) int {
		if c := cmp.Compare(Rank(y.Level), Rank(x.Level)); c != 0 {
			return c
		}
		return cmp.Compare(order[x.Code], order[y.Code])
	})
	if out == nil {
		out = []Finding{}
	}
	return out
}
