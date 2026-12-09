// Package report renders a set of findings. Render is the seam; the terminal
// and JSON forms are two adapters behind it. Callers pick a form and never deal
// with formatting details.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"pcapsentry/internal/detect"
	"pcapsentry/internal/traffic"
)

// Summary is the capture + findings overview shared by both output forms.
type Summary struct {
	Path        string         `json:"path"`
	Source      string         `json:"source"`
	GeneratedAt time.Time      `json:"generated_at"`
	Packets     int            `json:"packets"`
	Flows       int            `json:"flows"`
	Exchanges   int            `json:"http_exchanges"`
	DurationSec float64        `json:"duration_seconds"`
	Counts      map[string]int `json:"severity_counts"`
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
		Path:        m.Path,
		Source:      m.Source,
		GeneratedAt: time.Now().UTC(),
		Packets:     m.Packets,
		Flows:       len(m.Flows),
		Exchanges:   len(m.Exchanges),
		DurationSec: m.Duration().Seconds(),
		Counts:      counts,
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
	fmt.Fprintf(w, "%s%s · %.1fs%s\n\n", p.dim, statLine(s), s.DurationSec, p.reset)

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
		fmt.Fprintf(w, "    %s\n", f.Description)
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "      %s·%s %s\n", p.dim, p.reset, e)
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
