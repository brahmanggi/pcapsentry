// Package report renders a set of findings. Render is the seam; the terminal
// and JSON forms are two adapters behind it. Callers pick a form and never deal
// with formatting details.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"pcapsentry/internal/capture"
	"pcapsentry/internal/detect"
)

// Summary is the capture + findings overview shared by both output forms.
type Summary struct {
	Path        string         `json:"path"`
	GeneratedAt time.Time      `json:"generated_at"`
	Packets     int            `json:"packets"`
	Flows       int            `json:"flows"`
	DurationSec float64        `json:"duration_seconds"`
	Counts      map[string]int `json:"severity_counts"`
}

type jsonReport struct {
	Summary  Summary          `json:"summary"`
	Findings []detect.Finding `json:"findings"`
}

func buildSummary(c *capture.Capture, findings []detect.Finding) Summary {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity.String()]++
	}
	return Summary{
		Path:        c.Path,
		GeneratedAt: time.Now().UTC(),
		Packets:     c.Packets,
		Flows:       len(c.Flows),
		DurationSec: c.Duration().Seconds(),
		Counts:      counts,
	}
}

// JSON writes a machine-readable report.
func JSON(w io.Writer, c *capture.Capture, findings []detect.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{Summary: buildSummary(c, findings), Findings: findings})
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
func Terminal(w io.Writer, c *capture.Capture, findings []detect.Finding, color bool) {
	p := newPalette(color)
	s := buildSummary(c, findings)

	fmt.Fprintf(w, "%s%spcapsentry%s  %s\n", p.bold, p.blue, p.reset, c.Path)
	fmt.Fprintf(w, "%s%d packets · %d flows · %.1fs capture%s\n\n",
		p.dim, s.Packets, s.Flows, s.DurationSec, p.reset)

	if len(findings) == 0 {
		fmt.Fprintf(w, "%sNo findings. Nothing in this capture matched the detectors.%s\n", p.dim, p.reset)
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
