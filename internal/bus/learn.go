package bus

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/betulaydurmuss/gearloft/internal/modbus"
	"github.com/betulaydurmuss/gearloft/internal/policy"
)

// Skip is something learn left out of a draft, and why.
type Skip struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Draft is a policy drafted from a capture, with what was left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// suspect are the warnings that keep a master out of a draft.
var suspect = []string{"function-scan", "unit-scan", "address-sweep", "malformed"}

// gap is how many unwritten addresses may sit inside one writer span.
const gap = 8

// Learn drafts a policy from a capture of a healthy plant: its networks,
// its masters, who wrote which coils and registers of each device, and
// the write rate with room to spare. Masters with serious findings are
// left out.
func (b *Bus) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Networks: b.networks(), Masters: []netip.Prefix{}, Writers: []policy.Writer{}, Ranges: []policy.Range{}, Ports: []uint16{}},
		Skipped: []Skip{}}
	blame := map[netip.Addr]string{}
	for _, f := range b.derive() {
		if f.Kind != KindMaster && f.Kind != KindHost || f.Level != Bad && !slices.Contains(suspect, f.Code) {
			continue
		}
		a := netip.MustParseAddr(f.Subject)
		if blame[a] == "" {
			blame[a] = strings.ToLower(f.Title[:1]) + f.Title[1:]
		}
	}
	for _, a := range slices.SortedFunc(maps.Keys(blame), netip.Addr.Compare) {
		d.Skipped = append(d.Skipped, Skip{a.String(), blame[a]})
	}
	rate := 0
	for _, ms := range b.sortedMasters() {
		if blame[ms.addr] != "" {
			continue
		}
		d.Policy.Masters = append(d.Policy.Masters, netip.PrefixFrom(ms.addr, ms.addr.BitLen()))
		rate = max(rate, peak(ms.writeSecs))
	}
	ports := map[uint16]bool{}
	for _, dv := range b.sortedDevices() {
		for _, tb := range []string{modbus.Coils, modbus.Holding} {
			b.learnWriters(d.Policy, dv, tb, blame)
		}
	}
	for _, l := range b.links {
		if blame[l.master] == "" && l.requests > 0 {
			ports[l.server.Port()] = true
		}
	}
	if len(ports) > 1 || len(ports) == 1 && !ports[502] {
		d.Policy.Ports = slices.Sorted(maps.Keys(ports))
	}
	if rate > 0 {
		d.Policy.MaxRate = max(10, rate*2)
	}
	return d
}

// learnWriters adds a writer line for each run of written addresses of
// one table of a device that the same masters wrote.
func (b *Bus) learnWriters(p *policy.Policy, dv *device, tb string, blame map[netip.Addr]string) {
	cells := dv.cells[tb]
	dev := policy.Device{Addr: dv.key.server.Addr(), Unit: int(dv.key.unit)}
	if dv.key.server.Port() != 502 {
		dev.Port = dv.key.server.Port()
	}
	var cur *policy.Writer
	last := -1
	for _, a := range slices.Sorted(maps.Keys(cells)) {
		var who []netip.Addr
		for w := range cells[a].writers {
			if blame[w] == "" {
				who = append(who, w)
			}
		}
		if len(who) == 0 {
			continue
		}
		slices.SortFunc(who, netip.Addr.Compare)
		prs := make([]netip.Prefix, len(who))
		for i, w := range who {
			prs[i] = netip.PrefixFrom(w, w.BitLen())
		}
		if cur != nil && int(a)-last <= gap && slices.Equal(cur.Prefixes, prs) {
			cur.Span.To, last = a, int(a)
			continue
		}
		p.Writers = append(p.Writers, policy.Writer{Device: dev, Table: tb, Span: policy.Span{From: a, To: a}, Prefixes: prs})
		cur, last = &p.Writers[len(p.Writers)-1], int(a)
	}
}

// Text writes a draft as a policy file, with a note on what was left
// out.
func (d Draft) Text(source string) string {
	var sb strings.Builder
	comment := fmt.Sprintf("Drafted by gearloft from %s.\nEvery master and writer listed was seen in the capture: check each one before you rely on it.\nAdd range lines for the setpoints that must stay within bounds.", source)
	if len(d.Skipped) > 0 {
		comment += "\nLeft out:"
		for _, s := range d.Skipped {
			comment += fmt.Sprintf("\n  %s: %s", s.What, s.Why)
		}
	}
	_ = policy.Format(&sb, d.Policy, comment)
	return sb.String()
}
