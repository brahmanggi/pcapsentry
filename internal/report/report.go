// Package report renders a set of findings. Render is the seam; the terminal
// and JSON forms are two adapters behind it. Callers pick a form and never deal
// with formatting details.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"pcapsentry/internal/detect"
	"pcapsentry/internal/traffic"
)

// Version is the tool version, stamped into reports for provenance. Set by main.
var Version = "dev"

// Summary is the capture + findings overview shared by both output forms.
type Summary struct {
	Path         string         `json:"path"`
	Source       string         `json:"source"`
	SHA256       string         `json:"sha256,omitempty"`
	Tool         string         `json:"tool"`
	GeneratedAt  time.Time      `json:"generated_at"`
	CaptureStart time.Time      `json:"capture_start,omitempty"`
	CaptureEnd   time.Time      `json:"capture_end,omitempty"`
	Packets      int            `json:"packets"`
	Flows        int            `json:"flows"`
	Exchanges    int            `json:"http_exchanges"`
	DurationSec  float64        `json:"duration_seconds"`
	Counts       map[string]int `json:"severity_counts"`
}

type jsonReport struct {
	Summary  Summary          `json:"summary"`
	Findings []detect.Finding `json:"findings"`
}

func buildSummary(m *traffic.Model, findings []detect.Finding) Summary {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity.String()]++
	}
	return Summary{
		Path:         m.Path,
		Source:       m.Source,
		SHA256:       m.SHA256,
		Tool:         "pcapsentry " + Version,
		GeneratedAt:  time.Now().UTC(),
		CaptureStart: m.Start.UTC(),
		CaptureEnd:   m.End.UTC(),
		Packets:      m.Packets,
		Flows:        len(m.Flows),
		Exchanges:    len(m.Exchanges),
		DurationSec:  m.Duration().Seconds(),
		Counts:       counts,
	}
}

// JSON writes a machine-readable report.
func JSON(w io.Writer, m *traffic.Model, findings []detect.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{Summary: buildSummary(m, findings), Findings: findings})
}

// ANSI colour codes, suppressed when color is false.
type palette struct{ reset, dim, bold, red, mag, yel, cyan, blue string }

func newPalette(color bool) palette {
	if !color {
		return palette{}
	}
	return palette{
		reset: "\033[0m", dim: "\033[2m", bold: "\033[1m",
		red: "\033[31m", mag: "\033[35m", yel: "\033[33m", cyan: "\033[36m", blue: "\033[34m",
	}
}

func (p palette) sevColor(s detect.Severity) string {
	switch s {
	case detect.Critical:
		return p.mag
	case detect.High:
		return p.red
	case detect.Medium:
		return p.yel
	case detect.Low:
		return p.cyan
	default:
		return p.dim
	}
}

// Terminal writes a human-readable report. color toggles ANSI styling.
func Terminal(w io.Writer, m *traffic.Model, findings []detect.Finding, color bool) {
	p := newPalette(color)
	s := buildSummary(m, findings)

	fmt.Fprintf(w, "%s%spcapsentry%s  %s %s(%s)%s\n", p.bold, p.blue, p.reset, s.Path, p.dim, s.Source, p.reset)
	fmt.Fprintf(w, "%s%s · %.1fs%s\n", p.dim, statLine(s), s.DurationSec, p.reset)
	if s.SHA256 != "" {
		fmt.Fprintf(w, "%ssha256 %s%s\n", p.dim, s.SHA256, p.reset)
	}
	if !s.CaptureStart.IsZero() {
		fmt.Fprintf(w, "%swindow %s → %s UTC · %s%s\n",
			p.dim, s.CaptureStart.Format("2006-01-02 15:04:05"), s.CaptureEnd.Format("2006-01-02 15:04:05"), s.Tool, p.reset)
	}
	fmt.Fprintln(w)

	if len(findings) == 0 {
		fmt.Fprintf(w, "%sNo findings. Nothing in this input matched the detectors.%s\n", p.dim, p.reset)
		return
	}

	// One-line severity tally.
	order := []detect.Severity{detect.Critical, detect.High, detect.Medium, detect.Low, detect.Info}
	fmt.Fprintf(w, "%sFindings:%s ", p.bold, p.reset)
	for _, sev := range order {
		if n := s.Counts[sev.String()]; n > 0 {
			fmt.Fprintf(w, "%s%s %d%s  ", p.sevColor(sev), sev, n, p.reset)
		}
	}
	fmt.Fprintf(w, "\n\n")

	for i, f := range findings {
		col := p.sevColor(f.Severity)
		label := f.Category
		if f.Detector != f.Category {
			label = f.Category + "/" + f.Detector
		}
		fmt.Fprintf(w, "%s%s[%s]%s %s%s%s  %s(%s)%s\n",
			p.bold, col, f.Severity, p.reset,
			p.bold, f.Title, p.reset,
			p.dim, label, p.reset)
		if f.Src != "" || f.Dst != "" {
			fmt.Fprintf(w, "    %ssrc%s %s  %s→%s  %sdst%s %s\n", p.dim, p.reset, orDash(f.Src), p.dim, p.reset, p.dim, p.reset, orDash(f.Dst))
		}
		if f.Technique != "" {
			fmt.Fprintf(w, "    %sATT&CK%s %s\n", p.dim, p.reset, f.Technique)
		}
		if !f.FirstSeen.IsZero() {
			fmt.Fprintf(w, "    %sseen%s %s → %s UTC\n", p.dim, p.reset,
				f.FirstSeen.UTC().Format("15:04:05"), f.LastSeen.UTC().Format("15:04:05"))
		}
		fmt.Fprintf(w, "    %s\n", f.Description)
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "      %s·%s %s\n", p.dim, p.reset, e)
		}
		if f.WiresharkFilter != "" {
			fmt.Fprintf(w, "    %sfilter%s %s\n", p.dim, p.reset, f.WiresharkFilter)
		}
		if f.Recommendation != "" {
			fmt.Fprintf(w, "    %s↳ %s%s\n", p.dim, f.Recommendation, p.reset)
		}
		if i < len(findings)-1 {
			fmt.Fprintln(w)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// IOCs writes the indicators extracted from findings as CSV, one row per unique
// (type, value), carrying the highest severity and earliest/latest sighting —
// ready to feed a blocklist, SIEM watchlist, or threat-intel platform.
func IOCs(w io.Writer, findings []detect.Finding) error {
	type row struct {
		typ, val    string
		sev         detect.Severity
		detector    string
		technique   string
		first, last time.Time
	}
	rows := map[string]*row{}
	for _, f := range findings {
		for _, ind := range f.Indicators {
			key := ind.Type + "|" + ind.Value
			r := rows[key]
			if r == nil {
				r = &row{typ: ind.Type, val: ind.Value, sev: f.Severity, detector: f.Detector, technique: f.Technique, first: f.FirstSeen, last: f.LastSeen}
				rows[key] = r
			}
			if f.Severity > r.sev {
				r.sev, r.detector, r.technique = f.Severity, f.Detector, f.Technique
			}
			if !f.FirstSeen.IsZero() && (r.first.IsZero() || f.FirstSeen.Before(r.first)) {
				r.first = f.FirstSeen
			}
			if f.LastSeen.After(r.last) {
				r.last = f.LastSeen
			}
		}
	}
	ordered := make([]*row, 0, len(rows))
	for _, r := range rows {
		ordered = append(ordered, r)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].sev != ordered[j].sev {
			return ordered[i].sev > ordered[j].sev
		}
		if ordered[i].typ != ordered[j].typ {
			return ordered[i].typ < ordered[j].typ
		}
		return ordered[i].val < ordered[j].val
	})

	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{"type", "value", "severity", "detector", "attack_technique", "first_seen", "last_seen"}); err != nil {
		return err
	}
	for _, r := range ordered {
		if err := cw.Write([]string{
			r.typ, r.val, r.sev.String(), r.detector, r.technique,
			utcOrEmpty(r.first), utcOrEmpty(r.last),
		}); err != nil {
			return err
		}
	}
	return cw.Error()
}

func utcOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// statLine summarizes the input volume, adapting to the source: packet captures
// report packets/flows, log sources report HTTP exchanges.
func statLine(s Summary) string {
	if s.Packets > 0 {
		base := fmt.Sprintf("%d packets · %d flows", s.Packets, s.Flows)
		if s.Exchanges > 0 {
			base += fmt.Sprintf(" · %d HTTP", s.Exchanges)
		}
		return base
	}
	return fmt.Sprintf("%d HTTP exchanges", s.Exchanges)
}
