// Package detect defines the analysis seam: a Detector turns a parsed Capture
// into Findings. Every detection technique is an adapter behind the one small
// Detector interface, so the CLI, the reporter and the tests all cross the same
// surface. Add a technique by implementing Detector and registering it in All.
package detect

import (
	"sort"

	"pcapsentry/internal/capture"
)

// Severity ranks a finding from informational to critical.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "CRITICAL"
	case High:
		return "HIGH"
	case Medium:
		return "MEDIUM"
	case Low:
		return "LOW"
	default:
		return "INFO"
	}
}

// ParseSeverity maps a case-insensitive name to a Severity, for CLI filtering.
func ParseSeverity(s string) (Severity, bool) {
	switch s {
	case "info", "INFO":
		return Info, true
	case "low", "LOW":
		return Low, true
	case "medium", "MEDIUM", "med":
		return Medium, true
	case "high", "HIGH":
		return High, true
	case "critical", "CRITICAL", "crit":
		return Critical, true
	}
	return Info, false
}

// Category groups findings by the kind of threat.
const (
	CatClassic = "classic"   // scans, floods, brute force, ARP spoof, DNS tunnel, exfil
	CatAI      = "ai"        // LLM/AI traffic and abuse
	CatC2      = "c2"        // command-and-control / malware indicators
	CatAnomaly = "anomaly"   // statistical outliers
)

// Finding is one thing worth a human's attention. Evidence lines are concrete
// observations (IPs, counts, domains) that justify the finding.
type Finding struct {
	Detector       string   `json:"detector"`
	Category       string   `json:"category"`
	Severity       Severity `json:"-"`
	SeverityName   string   `json:"severity"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Src            string   `json:"src,omitempty"`
	Dst            string   `json:"dst,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
}

// Detector is the seam. One technique, one method, lots of logic hidden behind.
type Detector interface {
	Name() string
	Detect(c *capture.Capture) []Finding
}

// Config holds tunable thresholds so sensitivity can be adjusted without
// editing detector internals. Zero value is sensible via DefaultConfig.
type Config struct {
	PortScanDistinctPorts int   // distinct dst ports from one src => scan
	SynFloodMinSyns       int   // SYNs to one dst:port with few SYN-ACKs => flood
	BruteForceMinAttempts int   // connections to one auth service => brute force
	DNSTunnelMinQueries   int   // queries under one domain => possible tunnel
	ExfilMinBytes         int64 // outbound bytes internal->external => exfil
	BeaconMinConnections  int   // repeated connections => check periodicity
	BeaconMaxCV           float64
	FanOutDistinctHosts   int
}

// DefaultConfig returns thresholds tuned to flag real behaviour without drowning
// the user in noise on ordinary captures.
func DefaultConfig() Config {
	return Config{
		PortScanDistinctPorts: 20,
		SynFloodMinSyns:       100,
		BruteForceMinAttempts: 15,
		DNSTunnelMinQueries:   40,
		ExfilMinBytes:         5 << 20, // 5 MiB
		BeaconMinConnections:  6,
		BeaconMaxCV:           0.20,
		FanOutDistinctHosts:   50,
	}
}

// All returns every detector, each bound to cfg.
func All(cfg Config) []Detector {
	return []Detector{
		&classicDetector{cfg: cfg},
		&aiDetector{cfg: cfg},
		&c2Detector{cfg: cfg},
		&anomalyDetector{cfg: cfg},
	}
}

// Run executes every detector against c and returns findings sorted by
// descending severity (ties broken by detector name) with SeverityName filled.
func Run(c *capture.Capture, cfg Config) []Finding {
	var out []Finding
	for _, d := range All(cfg) {
		for _, f := range d.Detect(c) {
			f.SeverityName = f.Severity.String()
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Detector < out[j].Detector
	})
	return out
}

// finding is a small internal helper to build a Finding with less noise.
func finding(detector, cat string, sev Severity, title, desc string) Finding {
	return Finding{Detector: detector, Category: cat, Severity: sev, Title: title, Description: desc}
}
