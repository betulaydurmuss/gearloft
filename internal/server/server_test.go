package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/bus"
	"github.com/betulaydurmuss/gearloft/internal/capture"
	"github.com/betulaydurmuss/gearloft/internal/demo"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTest(t *testing.T, token string, maxUpload int64) (*httptest.Server, *capture.Set) {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	set := capture.NewSet(bus.Options{Policy: p})
	c := set.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), bytes.NewReader(demoBytes(t))); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Set: set, Token: token, MaxUpload: maxUpload, Heartbeat: 50 * time.Millisecond, Meta: Meta{Version: "test", Mode: "files"}}))
	t.Cleanup(srv.Close)
	return srv, set
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp
}

func TestAPI(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	var meta struct {
		Version  string
		Uploads  bool
		Policy   bool
		Captures []capture.Info
	}
	resp := get(t, srv.URL+"/api/meta", &meta)
	if meta.Version != "test" || meta.Uploads || !meta.Policy || len(meta.Captures) != 1 {
		t.Fatalf("%+v", meta)
	}
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	var v struct {
		Summary     struct{ Connections, Devices, Masters, Bad int }
		Connections []struct{ ID string }
		Devices     []struct{ Key string }
		Masters     []struct{ Addr, Worst string }
		Findings    []struct{ Code string }
		Activity    struct{ Requests []int }
	}
	get(t, srv.URL+"/api/captures/1", &v)
	if v.Summary.Bad != 5 || len(v.Connections) != 36 || len(v.Devices) != 20 || len(v.Masters) != 9 ||
		len(v.Findings) != 22 || len(v.Activity.Requests) == 0 {
		t.Fatalf("%+v", v.Summary)
	}
	var cd struct {
		ID, Master   string
		Transactions []struct{ Name, Answer string }
	}
	get(t, srv.URL+"/api/captures/1/connections/c1", &cd)
	if cd.ID != "c1" || cd.Master != "192.0.2.5" || len(cd.Transactions) == 0 || cd.Transactions[0].Answer != "ok" {
		t.Fatalf("%+v", cd.ID)
	}
	var dd struct {
		Key, Label, Worst string
		Cells             []struct{ Addr int }
		History           []struct{ Master string }
	}
	get(t, srv.URL+"/api/captures/1/device?key=192.0.2.10%3A502%2F1", &dd)
	if dd.Key != "192.0.2.10:502/1" || dd.Label != "Example Controls EC-410 v4.2.1" || dd.Worst != "bad" || len(dd.Cells) == 0 || len(dd.History) == 0 {
		t.Fatalf("%+v", dd.Key)
	}
	var md struct {
		Addr  string
		Known bool
		Peak  int
	}
	get(t, srv.URL+"/api/captures/1/masters/::ffff:192.0.2.41", &md)
	if md.Addr != "192.0.2.41" || md.Known || md.Peak != 30 {
		t.Fatalf("%+v", md)
	}
	var d Draft
	get(t, srv.URL+"/api/captures/1/learn", &d)
	if !strings.Contains(d.Text, "network 192.0.2.0/24") || !strings.Contains(d.Text, "writer 192.0.2.10/1 coils 2 192.0.2.5/32") ||
		len(d.Skipped) == 0 || !strings.Contains(d.Text, "check each one before you rely on it") {
		t.Fatalf("%+v", d)
	}
	var pv struct {
		Policy struct {
			Masters []string
			Writers []struct{ Table string }
		}
		Text string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if len(pv.Policy.Masters) != 3 || len(pv.Policy.Writers) != 6 || !strings.Contains(pv.Text, "max-rate 20") {
		t.Fatalf("%+v", pv)
	}
	var checks []struct{ Code string }
	get(t, srv.URL+"/api/checks", &checks)
	if len(checks) != len(bus.Checks) {
		t.Fatal(len(checks))
	}
	for path, code := range map[string]int{
		"/api/captures/9":                                 http.StatusNotFound,
		"/api/captures/9/device?key=x":                    http.StatusNotFound,
		"/api/captures/1/device?key=192.0.2.10%3A502%2F9": http.StatusNotFound,
		"/api/captures/1/device":                          http.StatusNotFound,
		"/api/captures/9/masters/192.0.2.5":               http.StatusNotFound,
		"/api/captures/1/masters/192.0.2.99":              http.StatusNotFound,
		"/api/captures/1/masters/x":                       http.StatusBadRequest,
		"/api/captures/1/masters/fe80::1%25eth0":          http.StatusBadRequest,
		"/api/captures/9/connections/c1":                  http.StatusNotFound,
		"/api/captures/1/connections/c9999":               http.StatusNotFound,
		"/api/captures/1/report?format=pdf":               http.StatusBadRequest,
		"/healthz":                                        http.StatusOK,
		"/":                                               http.StatusOK,
	} {
		if r := get(t, srv.URL+path, nil); r.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, code)
		}
	}
}
func TestNoPolicy(t *testing.T) {
	set := capture.NewSet(bus.Options{})
	srv := httptest.NewServer(New(Options{Set: set}))
	defer srv.Close()
	var pv struct {
		Policy *struct{}
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if pv.Policy != nil || pv.Text != "" {
		t.Fatalf("%+v", pv)
	}
}

func TestReport(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	resp, err := http.Get(srv.URL + "/api/captures/1/report")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "# Modbus audit: demo.pcap") || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="gearloft-demo.md"`) {
		t.Fatalf("%s %s", resp.Header.Get("Content-Disposition"), b[:40])
	}
	r := get(t, srv.URL+"/api/captures/1/report?format=json", nil)
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	r = get(t, srv.URL+"/api/captures/1/report?format=table", nil)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(r.Header.Get("Content-Type"))
	}
}

func TestToken(t *testing.T) {
	srv, _ := newTest(t, "s3cret", 0)
	if r := get(t, srv.URL+"/api/meta", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=wrong", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=s3cret", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("query token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: %v %v", resp, err)
	}
	resp.Body.Close()
	// The page itself needs no token; it asks for one.
	if r := get(t, srv.URL+"/", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", r.StatusCode)
	}
}

func post(t *testing.T, url string, body []byte) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestUpload(t *testing.T) {
	srv, set := newTest(t, "", 64<<20)
	code, m := post(t, srv.URL+"/api/captures?name=../../etc/other%20one.pcap", demoBytes(t))
	if code != http.StatusCreated || m["name"] != "other_one.pcap" || m["id"] != "2" {
		t.Fatalf("%d %v", code, m)
	}
	if len(set.Infos()) != 2 {
		t.Fatal("capture not added")
	}
	code, _ = post(t, srv.URL+"/api/captures?name=x", []byte("plain text, not packets"))
	if code != http.StatusUnsupportedMediaType || len(set.Infos()) != 2 {
		t.Fatalf("text upload: %d, %d captures", code, len(set.Infos()))
	}

	small, _ := newTest(t, "", 1000)
	if code, _ := post(t, small.URL+"/api/captures", demoBytes(t)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
	off, _ := newTest(t, "", 0)
	if code, _ := post(t, off.URL+"/api/captures", demoBytes(t)); code != http.StatusForbidden {
		t.Fatalf("uploads off: %d", code)
	}
}

func TestPolicyCheck(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	code, m := post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmax-rate 30\n"))
	if code != http.StatusOK || m["ok"] != true || m["policy"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	code, m = post(t, srv.URL+"/api/policy/check", []byte("network 192.0.2.0/24\nmax-rate fast\n"))
	if code != http.StatusOK || m["ok"] != false || !strings.HasPrefix(m["error"].(string), "policy:2:") {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := post(t, srv.URL+"/api/policy/check", bytes.Repeat([]byte("#"), 70<<10)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("long body: %d", code)
	}
}

func TestStream(t *testing.T) {
	srv, set := newTest(t, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var events []string
	beat := false
	added := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
			if !added {
				added = true
				set.Add("second", "x")
			}
		}
		if strings.HasPrefix(line, ": beat") {
			beat = true
		}
		if len(events) >= 2 && beat {
			break
		}
	}
	if len(events) < 2 || events[0] != "hello" || events[1] != "captures" || !beat {
		t.Fatalf("events %v beat %v", events, beat)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{"": "capture", "a b.pcap": "a_b.pcap", `..\..\x.pcap`: "x.pcap", "/": "capture", strings.Repeat("a", 100): strings.Repeat("a", 80)}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}
