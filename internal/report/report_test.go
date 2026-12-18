package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/bus"
	"github.com/betulaydurmuss/gearloft/internal/capture"
	"github.com/betulaydurmuss/gearloft/internal/demo"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		c := capture.New("1", "demo.pcap", "demo.pcap", bus.Options{Policy: p})
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: bus.Bad}); len(got) != 5 || got[len(got)-1].Level != bus.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: bus.Warn}); len(got) != 20 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "unauthorized-write"}); len(got) != 3 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(),
		"demo.pcap  ethernet  ",
		"policy demo.policy: unsafe: the process can be changed by the wrong hands",
		"requests from 9 masters to 20 devices on 4 servers in 36 connections; 62 writes,",
		"; 1 unreadable",
		"network 192.0.2.0/24",
		"findings: 5 bad, 15 warn, 2 info",
		"LEVEL  FINDING",
		"master 192.0.2.40",
		"device 192.0.2.12:502/3")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: bus.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  bus.Summary   `json:"summary"`
		Findings []bus.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 5 || j.Summary.Devices != 20 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "diagnostic-control"}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Modbus audit: demo.pcap", "no policy", "## Devices", "| 192.0.2.10:502/1 | Example Controls EC-410 v4.2.1 |",
		"## Masters", "| 198.51.100.23 (outside) | not listed |", "### bad:", "*What to do:*")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "malformed", Level: bus.Bad}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    bus.Summary
		want string
	}{
		{bus.Summary{Bad: 1, Warn: 2}, "unsafe: the process can be changed by the wrong hands"},
		{bus.Summary{Warn: 1}, "needs attention"},
		{bus.Summary{Info: 3}, "clean"},
		{bus.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(bus.Summary{Info: 1}) != bus.Info || Worst(bus.Summary{}) != "" {
		t.Fatal("worst")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Connections(&b, v.Connections, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "CONN  MASTER", "192.0.2.13:5020 (odd port)", "reset by device")
	b.Reset()
	if err := Devices(&b, v.Devices, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "| Device | Identity |", "| 192.0.2.12:502/3 | - |", "8 coils, 18 holding registers, 16 input registers")
	b.Reset()
	if err := Masters(&b, v.Masters, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "203.0.113.66 (outside)", "not listed", "+15")
	b.Reset()
	if err := Masters(&b, v.Masters, JSON); err != nil {
		t.Fatal(err)
	}
	var ms []bus.Master
	if err := json.Unmarshal(b.Bytes(), &ms); err != nil || len(ms) != 9 {
		t.Fatal(err, len(ms))
	}
	if Devices(&b, v.Devices, "xml") == nil || Connections(failWriter{}, v.Connections, Table) == nil {
		t.Fatal("errors lost")
	}
}

func TestDetailPages(t *testing.T) {
	view(t)
	var b bytes.Buffer
	cd, _ := demoCap.Connection("c1")
	if err := ConnectionDetail(&b, cd, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "connection c1", "master    192.0.2.5", "REQUESTS", "read holding registers 100-103", "1450 1420 3 0", "ok")
	b.Reset()
	d, _ := demoCap.Device("192.0.2.10:502/1")
	if err := DeviceDetail(&b, d, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Device 192.0.2.10:502/1", "vendor Example Controls, product code EC-410, revision v4.2.1", "## Points",
		"| holding registers | 100 |", "written outside 0 to 1800", "## Writes", "not allowed by the policy", "## Findings", "**bad**")
	b.Reset()
	dl, _ := demoCap.Device("192.0.2.11:502/1")
	if err := DeviceDetail(&b, dl, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "EXCEPTIONS", "illegal data address", "FUNCTIONS")
	b.Reset()
	m, _ := demoCap.Master(netip.MustParseAddr("198.51.100.23"))
	if err := MasterDetail(&b, m, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "master 198.51.100.23", "outside the network, not listed in the policy", "DEVICES", "encapsulated interface", "CONNECTIONS", "device-identification")
	b.Reset()
	in, _ := demoCap.Master(netip.MustParseAddr("192.0.2.6"))
	if err := MasterDetail(&b, in, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "inside the network, listed in the policy", "## Findings", "None.")
	b.Reset()
	if err := ConnectionDetail(&b, cd, JSON); err != nil || !strings.Contains(b.String(), `"transactions"`) {
		t.Fatal(err)
	}
	if DeviceDetail(&b, d, "xml") == nil || MasterDetail(failWriter{}, m, Table) == nil {
		t.Fatal("errors lost")
	}
	// A device with no identity, outside, with unreadable values and
	// refused writes.
	b.Reset()
	odd := bus.DeviceDetail{Device: bus.Device{Key: "203.0.113.9:502/1", Server: "203.0.113.9:502", Unit: 1, Tables: map[string]int{}},
		Cells: []bus.Cell{{Table: "coils", Addr: 1, Value: -1, Min: -1}}, CellsOmitted: 3,
		History: []bus.Write{{Master: "192.0.2.5", Table: "coils", Addr: 1, Qty: 1, Values: []int{-1}, Refused: "illegal data value"}}}
	if err := DeviceDetail(&b, odd, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "outside the network", "3 more points not shown.", "refused: illegal data value", "?")
	oc := bus.ConnectionDetail{Connection: bus.Connection{ID: "c9", OddPort: true, Server: "192.0.2.13:5020"},
		Transactions: []bus.Transaction{{Name: "diagnostics", Note: "force listen only mode", Answer: "no answer"}}}
	b.Reset()
	if err := ConnectionDetail(&b, oc, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "not a Modbus port in the policy", "diagnostics (force listen only mode)", "no answer")
}

func TestChecks(t *testing.T) {
	var b bytes.Buffer
	if err := Checks(&b, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "LEVEL  CODE", "unauthorized-write", "policy")
	b.Reset()
	if err := Checks(&b, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "## unauthorized-write (bad, needs a policy)", "*What to do:*")
	b.Reset()
	if err := Checks(&b, JSON); err != nil {
		t.Fatal(err)
	}
	var cs []bus.Check
	if err := json.Unmarshal(b.Bytes(), &cs); err != nil || len(cs) != len(bus.Checks) {
		t.Fatal(err)
	}
	if Checks(&b, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "host") != "3 hosts" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" || secs(0) != "-" {
		t.Fatal("list")
	}
	if span(4, 1) != "4" || span(4, 3) != "4-6" || ints([]int{1, -1}) != "1 ?" || points(nil) != "-" {
		t.Fatal("span")
	}
	if subject(bus.Finding{Kind: bus.KindDevice, Subject: "x"}) != "device x" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
