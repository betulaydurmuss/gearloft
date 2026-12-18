// Package policy reads the rules of a site: its networks, the hosts
// allowed to act as Modbus masters, who may write which coils and
// registers of which device, the values setpoints must stay within and
// how fast masters may write.
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Defaults for limits a policy does not set.
const (
	DefaultMaxRate = 20
)

// DefaultPorts are the ports Modbus TCP is expected on.
var DefaultPorts = []uint16{502}

// Device names one device or a set of them: an address, optionally a port
// and a unit identifier. Any matches every device.
type Device struct {
	Any  bool       `json:"any,omitempty"`
	Addr netip.Addr `json:"addr"`
	// Port is zero for any port, Unit is -1 for any unit.
	Port uint16 `json:"port,omitempty"`
	Unit int    `json:"unit"`
}

// Match reports whether a device at server, with the unit given, is one
// of those named.
func (d Device) Match(server netip.AddrPort, unit uint8) bool {
	if d.Any {
		return true
	}
	return d.Addr == server.Addr().Unmap() && (d.Port == 0 || d.Port == server.Port()) && (d.Unit < 0 || d.Unit == int(unit))
}

// String writes the device as a policy names it.
func (d Device) String() string {
	if d.Any {
		return "*"
	}
	s := d.Addr.String()
	if d.Port != 0 {
		s = netip.AddrPortFrom(d.Addr, d.Port).String()
	}
	if d.Unit >= 0 {
		s += "/" + strconv.Itoa(d.Unit)
	}
	return s
}

// Span is a range of addresses, both ends included.
type Span struct {
	From uint16 `json:"from"`
	To   uint16 `json:"to"`
}

// Has reports whether a is in the span.
func (s Span) Has(a uint16) bool { return a >= s.From && a <= s.To }

// Overlaps reports whether the n addresses from a meet the span.
func (s Span) Overlaps(a uint16, n int) bool {
	end := int(a) + max(n, 1) - 1
	return int(s.From) <= end && int(a) <= int(s.To)
}

func (s Span) String() string {
	switch {
	case s.From == 0 && s.To == 0xffff:
		return "*"
	case s.From == s.To:
		return strconv.Itoa(int(s.From))
	}
	return fmt.Sprintf("%d-%d", s.From, s.To)
}

// Writer lets the hosts in Prefixes write a span of a table of a device.
type Writer struct {
	Device   Device         `json:"device"`
	Table    string         `json:"table"`
	Span     Span           `json:"span"`
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Text writes the rule's subject, without the hosts.
func (w Writer) Text() string {
	return fmt.Sprintf("%s %s %s", w.Device, w.Table, w.Span)
}

// Range keeps the values written to one holding register within bounds.
type Range struct {
	Device Device `json:"device"`
	Addr   uint16 `json:"addr"`
	Min    int    `json:"min"`
	Max    int    `json:"max"`
	Label  string `json:"label,omitempty"`
}

// Policy is a parsed policy file.
type Policy struct {
	Source   string         `json:"source"`
	Networks []netip.Prefix `json:"networks"`
	Masters  []netip.Prefix `json:"masters"`
	Writers  []Writer       `json:"writers"`
	Ranges   []Range        `json:"ranges"`
	// Diagnostics is "allow" when restart and listen-only commands are
	// part of normal work, else "" or "deny".
	Diagnostics string   `json:"diagnostics,omitempty"`
	Ports       []uint16 `json:"ports"`
	MaxRate     int      `json:"maxRate,omitempty"`
}

// Limits are the settings in force, defaults filled in.
type Limits struct {
	AllowDiagnostics bool     `json:"allowDiagnostics"`
	Ports            []uint16 `json:"ports"`
	MaxRate          int      `json:"maxRate"`
}

// Limits returns the settings in force. A nil policy has the defaults.
func (p *Policy) Limits() Limits {
	l := Limits{Ports: DefaultPorts, MaxRate: DefaultMaxRate}
	if p == nil {
		return l
	}
	l.AllowDiagnostics = p.Diagnostics == "allow"
	if len(p.Ports) > 0 {
		l.Ports = p.Ports
	}
	if p.MaxRate > 0 {
		l.MaxRate = p.MaxRate
	}
	return l
}

func within(prs []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(prs, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Local reports whether an address is in the policy's networks.
func (p *Policy) Local(a netip.Addr) bool { return p != nil && within(p.Networks, a) }

// KnownMaster reports whether a host may act as a master. A policy that
// lists no masters allows every host.
func (p *Policy) KnownMaster(a netip.Addr) bool {
	if p == nil || len(p.Masters) == 0 {
		return true
	}
	return within(p.Masters, a)
}

// MayWrite reports whether a host may write n addresses from addr of a
// table of a device. Spans no writer rule covers are open to anyone. When
// the write is refused, rules names the rules that keep it.
func (p *Policy) MayWrite(server netip.AddrPort, unit uint8, table string, addr uint16, n int, from netip.Addr) (ok bool, rules []string) {
	if p == nil {
		return true, nil
	}
	covered := false
	for _, w := range p.Writers {
		if w.Table != table || !w.Device.Match(server, unit) || !w.Span.Overlaps(addr, n) {
			continue
		}
		covered = true
		if within(w.Prefixes, from) {
			return true, nil
		}
		rules = append(rules, w.Text())
	}
	return !covered, rules
}

// RangeFor returns the bounds kept for a holding register, if any.
func (p *Policy) RangeFor(server netip.AddrPort, unit uint8, addr uint16) (Range, bool) {
	if p == nil {
		return Range{}, false
	}
	for _, r := range p.Ranges {
		if r.Addr == addr && r.Device.Match(server, unit) {
			return r, true
		}
	}
	return Range{}, false
}

const maxLine = 64 << 10

// Load reads a policy. Lines are statements; # starts a comment, at the
// start of a line or after a space. source names the file in errors.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []netip.Prefix{}, Masters: []netip.Prefix{}, Writers: []Writer{}, Ranges: []Range{}, Ports: []uint16{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		if i := strings.Index(text, " #"); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string) error {
	prefixes := func(args []string) ([]netip.Prefix, error) {
		if len(args) == 0 {
			return nil, errors.New("needs at least one address or prefix")
		}
		var out []netip.Prefix
		for _, a := range args {
			pr, err := prefix(a)
			if err != nil {
				return nil, err
			}
			out = append(out, pr)
		}
		return out, nil
	}
	switch f[0] {
	case "network":
		prs, err := prefixes(f[1:])
		if err != nil {
			return fmt.Errorf("network: %w", err)
		}
		p.Networks = append(p.Networks, prs...)
	case "master":
		prs, err := prefixes(f[1:])
		if err != nil {
			return fmt.Errorf("master: %w", err)
		}
		p.Masters = append(p.Masters, prs...)
	case "writer":
		if len(f) < 5 {
			return errors.New("writer: want DEVICE TABLE SPAN and one or more prefixes")
		}
		d, err := ParseDevice(f[1])
		if err != nil {
			return fmt.Errorf("writer: %w", err)
		}
		t, err := table(f[2])
		if err != nil {
			return fmt.Errorf("writer: %w", err)
		}
		s, err := ParseSpan(f[3])
		if err != nil {
			return fmt.Errorf("writer: %w", err)
		}
		prs, err := prefixes(f[4:])
		if err != nil {
			return fmt.Errorf("writer: %w", err)
		}
		p.Writers = append(p.Writers, Writer{d, t, s, prs})
	case "range":
		if len(f) < 5 {
			return errors.New("range: want DEVICE ADDRESS MIN MAX [LABEL]")
		}
		d, err := ParseDevice(f[1])
		if err != nil {
			return fmt.Errorf("range: %w", err)
		}
		a, err := strconv.ParseUint(f[2], 10, 16)
		if err != nil {
			return fmt.Errorf("range: address %q", f[2])
		}
		lo, err1 := strconv.Atoi(f[3])
		hi, err2 := strconv.Atoi(f[4])
		if err1 != nil || err2 != nil || lo > hi || lo < 0 || hi > 0xffff {
			return fmt.Errorf("range: bounds %q %q: want 0 <= MIN <= MAX <= 65535", f[3], f[4])
		}
		p.Ranges = append(p.Ranges, Range{d, uint16(a), lo, hi, strings.Join(f[5:], " ")})
	case "diagnostics":
		if len(f) != 2 || f[1] != "allow" && f[1] != "deny" {
			return errors.New("diagnostics: want allow or deny")
		}
		p.Diagnostics = f[1]
	case "modbus-ports":
		if len(f) < 2 {
			return errors.New("modbus-ports: needs at least one port")
		}
		for _, s := range f[1:] {
			n, err := strconv.ParseUint(s, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("modbus-ports: %q is not a port", s)
			}
			p.Ports = append(p.Ports, uint16(n))
		}
	case "max-rate":
		if len(f) != 2 {
			return errors.New("max-rate: want one number of writes a second")
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n < 1 || n > 100000 {
			return fmt.Errorf("max-rate: %q is not a number from 1 to 100000", f[1])
		}
		p.MaxRate = n
	default:
		return fmt.Errorf("unknown statement %q", f[0])
	}
	return nil
}

// ParseDevice reads "*", "ADDR", "ADDR:PORT", "ADDR/UNIT" or
// "ADDR:PORT/UNIT"; IPv6 with a port goes in brackets.
func ParseDevice(s string) (Device, error) {
	if s == "*" {
		return Device{Any: true, Unit: -1}, nil
	}
	d := Device{Unit: -1}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		u, err := strconv.ParseUint(s[i+1:], 10, 8)
		if err != nil {
			return Device{}, fmt.Errorf("device %q: unit must be 0 to 255", s)
		}
		d.Unit, s = int(u), s[:i]
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return Device{}, fmt.Errorf("device %q: port 0", s)
		}
		d.Addr, d.Port = ap.Addr().Unmap(), ap.Port()
		return d, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return Device{}, fmt.Errorf("device %q: not an address", s)
	}
	d.Addr = a.Unmap()
	return d, nil
}

// ParseSpan reads "*", "N" or "N-M".
func ParseSpan(s string) (Span, error) {
	if s == "*" {
		return Span{0, 0xffff}, nil
	}
	lo, hi, found := strings.Cut(s, "-")
	a, err := strconv.ParseUint(lo, 10, 16)
	if err != nil {
		return Span{}, fmt.Errorf("span %q: not an address", s)
	}
	b := a
	if found {
		if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
			return Span{}, fmt.Errorf("span %q: want FROM-TO with FROM <= TO", s)
		}
	}
	return Span{uint16(a), uint16(b)}, nil
}

func table(s string) (string, error) {
	switch s {
	case "coils", "coil":
		return "coils", nil
	case "holding", "registers", "holding-registers":
		return "holding registers", nil
	}
	return "", fmt.Errorf("table %q: want coils or holding", s)
}

// tableWord is how a policy file names a table.
func tableWord(t string) string {
	if t == "coils" {
		return "coils"
	}
	return "holding"
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a prefix", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an address", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func joinPrefixes(prs []netip.Prefix) string {
	s := make([]string, len(prs))
	for i, p := range prs {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

// Format writes a policy back as text that Load reads, with a comment on
// top when one is given.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, line := range strings.Split(comment, "\n") {
		if comment != "" {
			b.WriteString(strings.TrimRight("# "+line, " ") + "\n")
		}
	}
	if comment != "" {
		b.WriteString("\n")
	}
	if len(p.Networks) > 0 {
		fmt.Fprintf(&b, "network %s\n\n", joinPrefixes(p.Networks))
	}
	if len(p.Masters) > 0 {
		fmt.Fprintf(&b, "master %s\n\n", joinPrefixes(p.Masters))
	}
	for _, x := range p.Writers {
		fmt.Fprintf(&b, "writer %s %s %s %s\n", x.Device, tableWord(x.Table), x.Span, joinPrefixes(x.Prefixes))
	}
	if len(p.Writers) > 0 {
		b.WriteString("\n")
	}
	for _, r := range p.Ranges {
		fmt.Fprintf(&b, "%s\n", strings.TrimSpace(fmt.Sprintf("range %s %d %d %d %s", r.Device, r.Addr, r.Min, r.Max, r.Label)))
	}
	if len(p.Ranges) > 0 {
		b.WriteString("\n")
	}
	if p.Diagnostics != "" {
		fmt.Fprintf(&b, "diagnostics %s\n", p.Diagnostics)
	}
	if len(p.Ports) > 0 {
		ps := make([]string, len(p.Ports))
		for i, n := range p.Ports {
			ps[i] = strconv.Itoa(int(n))
		}
		fmt.Fprintf(&b, "modbus-ports %s\n", strings.Join(ps, " "))
	}
	if p.MaxRate > 0 {
		fmt.Fprintf(&b, "max-rate %d\n", p.MaxRate)
	}
	_, err := io.WriteString(w, strings.TrimRight(b.String(), "\n")+"\n")
	return err
}
