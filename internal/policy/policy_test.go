package policy

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

var example = `# The water works.
network 192.0.2.0/24

# Only the SCADA server and the engineering station are masters.
master 192.0.2.5 192.0.2.6

writer 192.0.2.10/1 coils 0-15 192.0.2.5
writer 192.0.2.10:502/1 holding 100-199 192.0.2.5 192.0.2.6 # setpoints
writer * holding 9000-9999 192.0.2.6
range 192.0.2.10/1 100 0 1800 pump speed
range 192.0.2.10/1 101 10 90

diagnostics deny
modbus-ports 502 5020
max-rate 30
`

var (
	plc   = netip.MustParseAddrPort("192.0.2.10:502")
	scada = netip.MustParseAddr("192.0.2.5")
	eng   = netip.MustParseAddr("192.0.2.6")
	other = netip.MustParseAddr("192.0.2.77")
)

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(example), "works.policy")
	if err != nil {
		t.Fatal(err)
	}
	if p.Source != "works.policy" || len(p.Networks) != 1 || len(p.Masters) != 2 || len(p.Writers) != 3 || len(p.Ranges) != 2 {
		t.Fatalf("%+v", p)
	}
	if !p.Local(other) || p.Local(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("Local")
	}
	if !p.KnownMaster(scada) || !p.KnownMaster(netip.MustParseAddr("::ffff:192.0.2.6")) || p.KnownMaster(other) {
		t.Fatal("KnownMaster")
	}
	l := p.Limits()
	if l.AllowDiagnostics || l.MaxRate != 30 || len(l.Ports) != 2 || l.Ports[1] != 5020 {
		t.Fatalf("%+v", l)
	}
	if ok, _ := p.MayWrite(plc, 1, "coils", 3, 1, scada); !ok {
		t.Fatal("scada may write coil 3")
	}
	if ok, rules := p.MayWrite(plc, 1, "coils", 3, 1, eng); ok || len(rules) != 1 || rules[0] != "192.0.2.10/1 coils 0-15" {
		t.Fatal(ok, rules)
	}
	if ok, _ := p.MayWrite(plc, 1, "coils", 14, 4, other); ok {
		t.Fatal("a write that reaches into a kept span is kept")
	}
	if ok, _ := p.MayWrite(plc, 1, "coils", 16, 4, other); !ok {
		t.Fatal("coils past the span are open")
	}
	if ok, _ := p.MayWrite(plc, 2, "coils", 3, 1, other); !ok {
		t.Fatal("unit 2 is not covered")
	}
	if ok, _ := p.MayWrite(plc, 1, "holding registers", 150, 1, eng); !ok {
		t.Fatal("eng may write setpoints")
	}
	if ok, rules := p.MayWrite(netip.MustParseAddrPort("192.0.2.30:502"), 9, "holding registers", 9500, 2, scada); ok || rules[0] != "* holding registers 9000-9999" {
		t.Fatal(ok, rules)
	}
	r, ok := p.RangeFor(plc, 1, 100)
	if !ok || r.Min != 0 || r.Max != 1800 || r.Label != "pump speed" {
		t.Fatalf("%+v", r)
	}
	if _, ok := p.RangeFor(plc, 1, 102); ok {
		t.Fatal("no range for 102")
	}
	if _, ok := p.RangeFor(netip.MustParseAddrPort("192.0.2.10:503"), 1, 100); !ok {
		t.Fatal("a range without a port holds on any port")
	}
	if _, ok := p.RangeFor(netip.MustParseAddrPort("192.0.2.11:502"), 1, 100); ok {
		t.Fatal("only that address")
	}
}

func TestNilAndDefaults(t *testing.T) {
	var p *Policy
	l := p.Limits()
	if l.AllowDiagnostics || l.MaxRate != DefaultMaxRate || len(l.Ports) != 1 || l.Ports[0] != 502 {
		t.Fatalf("%+v", l)
	}
	if p.Local(scada) || !p.KnownMaster(other) {
		t.Fatal("nil policy")
	}
	if ok, rules := p.MayWrite(plc, 1, "coils", 0, 1, other); !ok || rules != nil {
		t.Fatal("nil policy allows writes")
	}
	if _, ok := p.RangeFor(plc, 1, 0); ok {
		t.Fatal("nil policy has no ranges")
	}
	q, _ := Load(strings.NewReader("diagnostics allow\n"), "x")
	if !q.Limits().AllowDiagnostics || !q.KnownMaster(other) {
		t.Fatal("allow")
	}
}

func TestDevicesAndSpans(t *testing.T) {
	for in, want := range map[string]string{"*": "*", "192.0.2.10": "192.0.2.10", "192.0.2.10/3": "192.0.2.10/3", "192.0.2.10:502/0": "192.0.2.10:502/0",
		"[2001:db8::1]:502": "[2001:db8::1]:502", "::ffff:192.0.2.10": "192.0.2.10"} {
		d, err := ParseDevice(in)
		if err != nil || d.String() != want {
			t.Errorf("%s: %v %s", in, err, d)
		}
	}
	for _, bad := range []string{"x", "192.0.2.10/300", "192.0.2.10:0", "fe80::1%eth0"} {
		if _, err := ParseDevice(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for in, want := range map[string]string{"*": "*", "7": "7", "0-15": "0-15"} {
		s, err := ParseSpan(in)
		if err != nil || s.String() != want {
			t.Errorf("%s: %v %s", in, err, s)
		}
	}
	for _, bad := range []string{"x", "5-2", "1-x", "70000"} {
		if _, err := ParseSpan(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	s := Span{10, 20}
	if !s.Has(10) || s.Has(21) || !s.Overlaps(5, 6) || s.Overlaps(5, 5) || !s.Overlaps(20, 0) {
		t.Fatal("span")
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestLoadErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"network", "x:1: network: needs at least one"},
		{"network 300.1.1.1", "not an address"},
		{"master 192.0.2.0/33", "not a prefix"},
		{"master", "master: needs"},
		{"writer * coils 0", "writer: want DEVICE"},
		{"writer x coils 0 192.0.2.5", "writer: device"},
		{"writer * inputs 0 192.0.2.5", "table \"inputs\""},
		{"writer * coils 9-1 192.0.2.5", "span"},
		{"writer * coils 1 nope", "writer: \"nope\""},
		{"range * 1 2", "range: want"},
		{"range x 1 2 3", "range: device"},
		{"range * x 2 3", "range: address"},
		{"range * 1 9 3", "range: bounds"},
		{"diagnostics maybe", "diagnostics: want"},
		{"modbus-ports", "modbus-ports: needs"},
		{"modbus-ports 0", "not a port"},
		{"max-rate", "max-rate: want"},
		{"max-rate fast", "max-rate: \"fast\""},
		{"\n\nmaster 1", "x:3:"},
		{"frobnicate", "unknown statement"},
		{strings.Repeat("#", 70<<10), "line longer"},
	} {
		_, err := Load(strings.NewReader(c.text), "x")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.text[:min(len(c.text), 30)], err, c.want)
		}
	}
	if _, err := Load(failReader{}, "x"); err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatal(err)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(example), "works.policy")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := Format(&b, p, "Two lines\nof comment"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "# Two lines\n# of comment\n\nnetwork 192.0.2.0/24\n") || !strings.Contains(out, "writer 192.0.2.10:502/1 holding 100-199 192.0.2.5/32 192.0.2.6/32\n") ||
		!strings.Contains(out, "range 192.0.2.10/1 101 10 90\n") || !strings.HasSuffix(out, "max-rate 30\n") {
		t.Fatal(out)
	}
	q, err := Load(strings.NewReader(out), "again")
	if err != nil || len(q.Writers) != 3 || len(q.Ranges) != 2 || q.MaxRate != 30 || len(q.Ports) != 2 || q.Diagnostics != "deny" {
		t.Fatalf("%v %+v", err, q)
	}
	b.Reset()
	if err := Format(&b, &Policy{}, ""); err != nil || b.String() != "\n" {
		t.Fatalf("%q", b.String())
	}
}
