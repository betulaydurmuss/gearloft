// Package report writes what the analysis found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/gearloft/internal/bus"
	"github.com/betulaydurmuss/gearloft/internal/capture"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", bus.Info, bus.Warn, bus.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && bus.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see gearloft checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []bus.Finding, o Options) []bus.Finding {
	out := []bus.Finding{}
	for _, f := range fs {
		if o.Level != "" && bus.Rank(f.Level) < bus.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info  `json:"info"`
			Summary  bus.Summary   `json:"summary"`
			Findings []bus.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about, with its kind.
func subject(f bus.Finding) string { return f.Kind + " " + f.Subject }

// Worst is the worst level among a summary's findings, or "".
func Worst(s bus.Summary) string {
	switch {
	case s.Bad > 0:
		return bus.Bad
	case s.Warn > 0:
		return bus.Warn
	case s.Info > 0:
		return bus.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s bus.Summary) string {
	switch Worst(s) {
	case bus.Bad:
		return "unsafe: the process can be changed by the wrong hands"
	case bus.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s from %s to %s on %s in %s; %s, %s, %d refused, %d unanswered",
		plural(s.Requests, "request"), plural(s.Masters, "master"), plural(s.Devices, "device"), plural(s.Servers, "server"), plural(s.Connections, "connection"),
		plural(s.Writes, "write"), plural(s.Requests-s.Writes, "read"), s.Exceptions, s.Unanswered)
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if len(s.Networks) > 0 {
		line += "\nnetwork " + strings.Join(s.Networks, ", ")
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []bus.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Modbus audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Devices) > 0 {
		b.WriteString("\n## Devices\n\n")
		if err := table(&b, true, deviceHead, deviceRows(v.Devices)); err != nil {
			return err
		}
	}
	if len(v.Masters) > 0 {
		b.WriteString("\n## Masters\n\n")
		if err := table(&b, true, masterHead, masterRows(v.Masters)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := bus.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

func secs(s float64) string {
	if s == 0 {
		return "-"
	}
	return Dur(time.Duration(s * float64(time.Second)))
}

var connHead = []string{"Conn", "Master", "Server", "Units", "Requests", "Writes", "Exceptions", "Unanswered", "Ended", "Worst"}

func connRows(cs []bus.Connection) [][]string {
	out := make([][]string, 0, len(cs))
	for _, c := range cs {
		units := make([]string, len(c.Units))
		for i, u := range c.Units {
			units[i] = fmt.Sprint(u)
		}
		server := c.Server
		if c.OddPort {
			server += " (odd port)"
		}
		out = append(out, []string{c.ID, c.Master, server, orDash(list(units, 4)), fmt.Sprint(c.Requests), fmt.Sprint(c.Writes), fmt.Sprint(c.Exceptions),
			fmt.Sprint(c.Unanswered), c.Ended, orDash(c.Worst)})
	}
	return out
}

// Connections writes one line per connection that carried Modbus.
func Connections(w io.Writer, cs []bus.Connection, format string) error {
	return rows(w, format, cs, connHead, connRows(cs))
}

var deviceHead = []string{"Device", "Identity", "Masters", "Requests", "Reads", "Writes", "Exceptions", "Unanswered", "Points", "Worst"}

func points(tables map[string]int) string {
	var parts []string
	for _, t := range sortedKeys(tables) {
		parts = append(parts, fmt.Sprintf("%d %s", tables[t], t))
	}
	return orDash(strings.Join(parts, ", "))
}

func deviceRows(ds []bus.Device) [][]string {
	out := make([][]string, 0, len(ds))
	for _, d := range ds {
		key := d.Key
		if !d.Local {
			key += " (outside)"
		}
		out = append(out, []string{key, orDash(d.Label), orDash(list(d.Masters, 2)), fmt.Sprint(d.Requests), fmt.Sprint(d.Reads), fmt.Sprint(d.Writes),
			fmt.Sprint(d.Exceptions), fmt.Sprint(d.Unanswered), points(d.Tables), orDash(d.Worst)})
	}
	return out
}

// Devices writes one line per device: a server and a unit.
func Devices(w io.Writer, ds []bus.Device, format string) error {
	return rows(w, format, ds, deviceHead, deviceRows(ds))
}

var masterHead = []string{"Master", "Policy", "Devices", "Requests", "Writes", "Exceptions", "Peak/s", "Functions", "Worst"}

func masterRows(ms []bus.Master) [][]string {
	out := make([][]string, 0, len(ms))
	for _, m := range ms {
		addr := m.Addr
		if !m.Local {
			addr += " (outside)"
		}
		known := "listed"
		if !m.Known {
			known = "not listed"
		}
		out = append(out, []string{addr, known, orDash(list(m.Devices, 2)), fmt.Sprint(m.Requests), fmt.Sprint(m.Writes), fmt.Sprint(m.Exceptions),
			fmt.Sprint(m.Peak), orDash(list(m.Functions, 2)), orDash(m.Worst)})
	}
	return out
}

// Masters writes one line per master.
func Masters(w io.Writer, ms []bus.Master, format string) error {
	return rows(w, format, ms, masterHead, masterRows(ms))
}

// doc writes a detail page: a title, a table of settings, sections and
// the findings.
type doc struct {
	b  strings.Builder
	md bool
}

func (d *doc) title(kind, name string) {
	if d.md {
		fmt.Fprintf(&d.b, "# %s %s\n\n", kind, mdEscape(name))
	} else {
		fmt.Fprintf(&d.b, "%s %s\n\n", strings.ToLower(kind), name)
	}
}

func (d *doc) head(s string) {
	if d.md {
		fmt.Fprintf(&d.b, "\n## %s\n\n", s)
	} else {
		fmt.Fprintf(&d.b, "\n%s\n", strings.ToUpper(s))
	}
}

// table writes into a strings.Builder, which cannot fail.
func (d *doc) table(head []string, rows [][]string) { _ = table(&d.b, d.md, head, rows) }

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (d *doc) findings(fs []bus.Finding) {
	d.head("Findings")
	if len(fs) == 0 {
		d.b.WriteString("None.\n")
	}
	for _, f := range fs {
		if d.md {
			fmt.Fprintf(&d.b, "- **%s** %s: %s\n", f.Level, mdEscape(f.Title), mdEscape(f.Detail))
		} else {
			fmt.Fprintf(&d.b, "%-4s  %s: %s\n", f.Level, f.Code, f.Detail)
		}
	}
}

func detail(w io.Writer, format string, v any, fill func(d *doc)) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	d := &doc{md: format == Markdown}
	fill(d)
	return flush(w, &d.b, nil)
}

func (d *doc) uses(title, what, count string, us []bus.Use) {
	if len(us) == 0 {
		return
	}
	d.head(title)
	r := make([][]string, 0, len(us))
	for _, u := range us {
		r = append(r, []string{u.Key, fmt.Sprint(u.Count)})
	}
	d.table([]string{what, count}, r)
}

func (d *doc) connections(cs []bus.Connection) {
	if len(cs) == 0 {
		return
	}
	d.head("Connections")
	d.table(connHead, connRows(cs))
}

func ints(vs []int) string {
	s := make([]string, len(vs))
	for i, v := range vs {
		s[i] = fmt.Sprint(v)
		if v < 0 {
			s[i] = "?"
		}
	}
	return strings.Join(s, " ")
}

func span(addr, qty int) string {
	if qty <= 1 {
		return fmt.Sprint(addr)
	}
	return fmt.Sprintf("%d-%d", addr, addr+qty-1)
}

// ConnectionDetail writes one connection in full: its requests and
// answers and its findings.
func ConnectionDetail(w io.Writer, c bus.ConnectionDetail, format string) error {
	return detail(w, format, c, func(d *doc) {
		d.title("Connection", c.ID)
		server := c.Server
		if c.OddPort {
			server += ", not a Modbus port in the policy"
		}
		d.table([]string{"setting", "value"}, [][]string{
			{"master", c.Master},
			{"server", server},
			{"requests", fmt.Sprintf("%d, %d writes, %d refused, %d unanswered, %d answers nobody asked for", c.Requests, c.Writes, c.Exceptions, c.Unanswered, c.Orphans)},
			{"ended", c.Ended},
			{"time", clockTime(c.Start) + " to " + clockTime(c.End) + ", " + secs(c.Duration)},
		})
		if len(c.Transactions) > 0 {
			d.head("Requests")
			r := make([][]string, 0, len(c.Transactions))
			for _, t := range c.Transactions {
				what := t.Name
				if t.Table != "" {
					what += " " + span(t.Addr, t.Qty)
				}
				if t.Note != "" {
					what += " (" + t.Note + ")"
				}
				rtt := "-"
				if t.Answered {
					rtt = secs(t.RTT)
				}
				r = append(r, []string{clockTime(t.At), fmt.Sprint(t.TID), fmt.Sprint(t.Unit), what, orDash(ints(t.Values)), t.Answer, rtt})
			}
			d.table([]string{"time", "id", "unit", "request", "values", "answer", "took"}, r)
			if c.Omitted > 0 {
				fmt.Fprintf(&d.b, "%d more requests not kept.\n", c.Omitted)
			}
		}
		d.findings(c.Findings)
	})
}

// DeviceDetail writes one device in full: its identity, the points it
// was asked for, the writes it took and its findings.
func DeviceDetail(w io.Writer, v bus.DeviceDetail, format string) error {
	return detail(w, format, v, func(d *doc) {
		d.title("Device", v.Key)
		where := "inside the network"
		if !v.Local {
			where = "outside the network"
		}
		var ident []string
		for _, k := range []string{"vendor", "product code", "revision"} {
			if x := v.Identity[k]; x != "" {
				ident = append(ident, k+" "+x)
			}
		}
		d.table([]string{"setting", "value"}, [][]string{
			{"server", v.Server + ", unit " + fmt.Sprint(v.Unit) + ", " + where},
			{"identity", orDash(strings.Join(ident, ", "))},
			{"requests", fmt.Sprintf("%d: %d reads, %d writes, %d refused, %d unanswered", v.Requests, v.Reads, v.Writes, v.Exceptions, v.Unanswered)},
			{"points", points(v.Tables)},
			{"seen", clockTime(v.First) + " to " + clockTime(v.Last)},
		})
		d.uses("Masters", "master", "requests", v.MasterUses)
		d.uses("Functions", "function", "requests", v.Functions)
		d.uses("Exceptions", "exception", "times", v.ExceptionsBy)
		if len(v.Cells) > 0 {
			d.head("Points")
			r := make([][]string, 0, len(v.Cells))
			for _, c := range v.Cells {
				val, rng := "?", "-"
				if c.Value >= 0 {
					val = fmt.Sprint(c.Value)
				}
				if c.Min >= 0 {
					rng = fmt.Sprintf("%d to %d", c.Min, c.Max)
				}
				r = append(r, []string{c.Table, fmt.Sprint(c.Addr), val, fmt.Sprint(c.Reads), fmt.Sprint(c.Writes), rng, orDash(list(c.Writers, 2)), orDash(c.Flag)})
			}
			d.table([]string{"table", "address", "last value", "reads", "writes", "written", "writers", "note"}, r)
			if v.CellsOmitted > 0 {
				fmt.Fprintf(&d.b, "%d more points not shown.\n", v.CellsOmitted)
			}
		}
		if len(v.History) > 0 {
			d.head("Writes")
			r := make([][]string, 0, len(v.History))
			for _, x := range v.History {
				note := x.Flag
				if x.Refused != "" {
					note = strings.TrimPrefix(note+"; refused: "+x.Refused, "; ")
				}
				r = append(r, []string{clockTime(x.At), x.Master, x.Table, span(x.Addr, x.Qty), orDash(ints(x.Values)), orDash(note)})
			}
			d.table([]string{"time", "master", "table", "address", "values", "note"}, r)
		}
		d.findings(v.Findings)
	})
}

// MasterDetail writes one master in full: the devices it talked to, the
// functions it used, its connections and findings.
func MasterDetail(w io.Writer, m bus.MasterDetail, format string) error {
	return detail(w, format, m, func(d *doc) {
		d.title("Master", m.Addr)
		where := "inside the network"
		if !m.Local {
			where = "outside the network"
		}
		known := "listed in the policy"
		if !m.Known {
			known = "not listed in the policy"
		}
		d.table([]string{"setting", "value"}, [][]string{
			{"where", where + ", " + known},
			{"requests", fmt.Sprintf("%d to %s, %d writes, %d refused", m.Requests, plural(len(m.Devices), "device"), m.Writes, m.Exceptions)},
			{"write rate", fmt.Sprintf("at most %d in one second", m.Peak)},
			{"seen", clockTime(m.First) + " to " + clockTime(m.Last)},
		})
		d.uses("Devices", "device", "requests", m.DeviceUses)
		d.uses("Functions", "function", "requests", m.FuncUses)
		d.connections(m.Recent)
		d.findings(m.Findings)
	})
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, bus.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range bus.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(bus.Checks))
	for _, c := range bus.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
