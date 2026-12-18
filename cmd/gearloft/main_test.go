package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/gearloft/internal/demo"
	"github.com/betulaydurmuss/gearloft/internal/pcap"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcap"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "gearloft dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{
		{"audit"}, {"devices"}, {"masters"}, {"connections"}, {"learn"}, {"policy"},
		{"connection", "x.pcap"}, {"device", "-key", "192.0.2.1:502/1"}, {"master", "-addr", "192.0.2.1"},
	} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "the process can be changed by the wrong hands") || !strings.Contains(out, "unauthorized-write") ||
		!strings.Contains(out, "policy demo.policy") || !strings.Contains(out, "diagnostic-control") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "write-flood", file)
	var v struct {
		Summary  struct{ Devices int }
		Findings []struct{ Code, Subject string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Devices != 20 || len(v.Findings) != 1 || v.Findings[0].Subject != "192.0.2.41" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("a write the policy does not allow should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# Modbus audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, pol := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("devices", "-policy", pol, "-"); code != 0 || !strings.Contains(out, "192.0.2.12:502/3") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestDetails(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("connection", "-policy", pol, "-id", "c1", file)
	if code != 0 || !strings.Contains(out, "connection c1") || !strings.Contains(out, "REQUESTS") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, stderr := call("connection", "-id", "nope", file); code != 1 || !strings.Contains(stderr, "run connections") {
		t.Fatal(stderr)
	}
	code, out, _ = call("device", "-policy", pol, "-key", "192.0.2.10:502/1", "-format", "json", file)
	if code != 0 || !strings.Contains(out, `"label": "Example Controls EC-410 v4.2.1"`) {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, stderr := call("device", "-key", "192.0.2.10:502/9", file); code != 1 || !strings.Contains(stderr, "run devices") {
		t.Fatal(stderr)
	}
	code, out, _ = call("master", "-policy", pol, "-addr", "::ffff:203.0.113.66", file)
	if code != 0 || !strings.Contains(out, "master 203.0.113.66") || !strings.Contains(out, "function-scan") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, stderr := call("master", "-addr", "192.0.2.99", file); code != 1 || !strings.Contains(stderr, "run masters") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("master", "-addr", "nope", file); code != 1 || !strings.Contains(stderr, "-addr") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("masters", "-policy", pol, "-format", "markdown", file); code != 0 || !strings.Contains(out, "| 198.51.100.23 (outside) | not listed |") {
		t.Fatal(out)
	}
	if code, out, _ := call("connections", "-format", "json", file); code != 0 || !strings.Contains(out, `"server": "192.0.2.13:5020"`) {
		t.Fatal(out)
	}
}

func TestNoModbus(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("devices", eth)
	if code != 0 || !strings.Contains(stderr, "tcp port 502") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestLearnAndPolicy(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, stderr := call("learn", file)
	if code != 0 || !strings.Contains(out, "writer 192.0.2.10/1 coils 2 192.0.2.5/32") || !strings.Contains(out, "modbus-ports 502 5020") ||
		!strings.Contains(stderr, "left out 203.0.113.66: master tried many function codes") || !strings.Contains(out, "network 192.0.2.0/24") {
		t.Fatalf("%d\n%s\n%s", code, out, stderr)
	}
	learned := filepath.Join(t.TempDir(), "learned.policy")
	if code, out, _ := call("learn", "-o", learned, file); code != 0 || !strings.Contains(out, "masters and") {
		t.Fatal(out)
	}
	// A learned policy reads back.
	if code, out, _ := call("policy", "-check", learned); code != 0 || !strings.Contains(out, "learned.policy: 1 network, ") {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-example"); code != 0 || out != demo.Policy {
		t.Fatal(out)
	}
	want := "demo.policy: 1 network, 3 masters, 6 writers, 3 ranges; restart and listen-only flagged; at most 20 writes a second."
	if code, out, _ := call("policy", "-check", pol); code != 0 || !strings.Contains(out, want) {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "bad.policy")
	_ = os.WriteFile(bad, []byte("network 192.0.2.0/24\nmax-rate loud\n"), 0o600)
	if code, _, stderr := call("policy", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.policy:2") {
		t.Fatal(stderr)
	}
	// Nothing to learn from a capture with nothing in it.
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	data, _ := os.ReadFile(file)
	_ = os.WriteFile(empty, data[:24], 0o600)
	if code, _, stderr := call("learn", empty); code != 1 || !strings.Contains(stderr, "nothing to learn") {
		t.Fatal(stderr)
	}
}

func TestChecks(t *testing.T) {
	if code, out, _ := call("checks"); code != 0 || !strings.Contains(out, "setpoint-out-of-range") {
		t.Fatal(out)
	}
	if code, _, _ := call("checks", "-format", "csv"); code != 1 {
		t.Fatal("bad format")
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 100_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8769", "a b"); got != "http://127.0.0.1:8769/?token=a+b" {
		t.Fatal(got)
	}
	if count(1, "master") != "1 master" || count(2, "writer") != "2 writers" {
		t.Fatal(count(2, "writer"))
	}
}
