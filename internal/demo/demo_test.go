package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/bus"
	"github.com/betulaydurmuss/gearloft/internal/packet"
	"github.com/betulaydurmuss/gearloft/internal/pcap"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

func run(t *testing.T, withPolicy bool) *bus.Bus {
	t.Helper()
	var o bus.Options
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	b := bus.New(o)
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		b.Add(p, Start.Add(f.At))
	}
	return b
}

func found(b *bus.Bus) map[string][]string {
	m := map[string][]string{}
	for _, f := range b.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	return m
}

func TestEveryCheckIsFound(t *testing.T) {
	got := found(run(t, true))
	for _, c := range bus.Checks {
		if len(got[c.Code]) == 0 {
			t.Errorf("%s not found", c.Code)
		}
	}
	want := map[string][]string{
		"unauthorized-write":    {"192.0.2.31", "192.0.2.40", "192.0.2.41"},
		"setpoint-out-of-range": {"192.0.2.10:502/1"},
		"diagnostic-control":    {"192.0.2.11:502/1"},
		"unknown-master":        {"192.0.2.31", "192.0.2.40", "192.0.2.41", "192.0.2.42", "198.51.100.23", "203.0.113.66"},
		"function-scan":         {"203.0.113.66"},
		"unit-scan":             {"203.0.113.66"},
		"address-sweep":         {"192.0.2.40"},
		"exception-rate":        {"192.0.2.12:502/2"},
		"no-response":           {"192.0.2.12:502/3"},
		"write-flood":           {"192.0.2.41"},
		"rapid-toggle":          {"192.0.2.11:502/1"},
		"broadcast-write":       {"192.0.2.40"},
		"malformed":             {"192.0.2.42"},
		"device-identification": {"198.51.100.23"},
		"odd-port":              {"192.0.2.13:5020"},
	}
	for code, subjects := range want {
		if !slices.Equal(got[code], subjects) {
			t.Errorf("%s: %v", code, got[code])
		}
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
}

func TestPicture(t *testing.T) {
	b := run(t, true)
	s := b.Summary()
	if s.Servers != 4 || s.Masters != 9 || s.Devices != 20 || s.Malformed != 1 || s.Bad != 5 || s.Info != 2 || s.Unanswered != 46 ||
		s.Requests < 1200 || s.Writes != 62 || s.Duration < 590 || !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) {
		t.Fatalf("%+v", s)
	}
	d, ok := b.Device("192.0.2.10:502/1")
	if !ok || d.Label != "Example Controls EC-410 v4.2.1" || d.Worst != bus.Bad || d.Identity["vendor"] != "Example Controls" {
		t.Fatalf("%+v", d.Device)
	}
	var speed *bus.Cell
	for i, c := range d.Cells {
		if c.Table == "holding registers" && c.Addr == 100 {
			speed = &d.Cells[i]
		}
	}
	if speed == nil || speed.Max != 2600 || speed.Flag == "" || len(speed.Writers) != 2 {
		t.Fatalf("%+v", speed)
	}
	m, ok := b.Master(netip.MustParseAddr("203.0.113.66"))
	if !ok || m.Local || m.Known || len(m.Devices) != 17 || m.Devices[2] != "192.0.2.12:502/2" || m.Worst != bus.Warn || len(m.Findings) != 3 {
		t.Fatalf("%+v", m.Master)
	}
	cs := b.Connections()
	if len(cs) != 36 || cs[0].Master != "192.0.2.5" || cs[0].Requests < 300 {
		t.Fatalf("%+v", cs[0])
	}
	a := b.Activity()
	if a.Step != 1 || len(a.Requests) < 600 || len(a.Writes) != len(a.Requests) {
		t.Fatalf("%v", a.Step)
	}
}

func TestWithoutPolicy(t *testing.T) {
	b := run(t, false)
	got := found(b)
	for _, code := range []string{"unauthorized-write", "setpoint-out-of-range", "unknown-master"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy", code)
		}
	}
	if len(got["diagnostic-control"]) != 1 || len(got["odd-port"]) != 1 {
		t.Fatalf("%v", got)
	}
	d := b.Learn()
	var buf bytes.Buffer
	if err := policy.Format(&buf, d.Policy, "draft"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(strings.NewReader(buf.String()), "draft"); err != nil {
		t.Fatal(err)
	}
	if len(d.Policy.Writers) == 0 || len(d.Skipped) == 0 || len(d.Policy.Ports) != 2 {
		t.Fatalf("%+v", d)
	}
}

func TestPolicyNamesTheDemo(t *testing.T) {
	p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Masters) != 3 || len(p.Writers) != 6 || len(p.Ranges) != 3 || p.MaxRate != 20 || p.Diagnostics != "deny" {
		t.Fatalf("%+v", p)
	}
	if ok, _ := p.MayWrite(pumps, 1, "coils", 2, 1, scada); !ok {
		t.Fatal("SCADA may not run the pumps")
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 2000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 50 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 50 || n > 20000 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
	// Speed 0 means real time; a cancelled replay returns at once.
	Replay(ctx, 0, func(pcap.Packet) { t.Fatal("frame after cancel") })
}
