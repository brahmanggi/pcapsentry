// Command pcapsentry analyzes a pcap/pcapng capture — or a decrypted HTTP log
// from a TLS-terminating proxy / LLM gateway (HAR or JSONL) — for signs of
// AI-service abuse and other cyberattacks (scans, floods, brute force, ARP
// spoofing, DNS tunneling, exfiltration, prompt injection, C2 beaconing, DGA
// domains, and statistical anomalies), then prints a report to the terminal or
// as JSON.
package main

import (
	"flag"
	"fmt"
	"os"

	"strings"

	"pcapsentry/internal/detect"
	"pcapsentry/internal/intel"
	"pcapsentry/internal/report"
	"pcapsentry/internal/source"
)

const version = "0.4.0"

func main() {
	report.Version = version
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pcapsentry: "+err.Error())
		os.Exit(1)
	}
}

func run() error {
	var (
		asJSON  bool
		noColor bool
		minSev  string
		outPath string
		format  string
		iocPath string
		redact  bool
		intelP  string
	)
	fs := flag.NewFlagSet("pcapsentry", flag.ContinueOnError)
	fs.BoolVar(&asJSON, "json", false, "output findings as JSON")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI colors in terminal output")
	fs.StringVar(&minSev, "min-severity", "info", "minimum severity to report: info|low|medium|high|critical")
	fs.StringVar(&format, "format", "auto", "input format: auto|pcap|har|jsonl")
	fs.BoolVar(&redact, "redact", false, "mask secrets/PII in request/response body snippets in output")
	fs.StringVar(&intelP, "intel", "", "match against local threat-intel feed(s) of known-bad domains/IPs/CIDRs (comma-separated paths)")
	fs.StringVar(&iocPath, "iocs", "", "also write extracted IOCs as CSV to this path (- for stdout)")
	fs.StringVar(&outPath, "out", "", "write output to a file instead of stdout")
	fs.StringVar(&outPath, "o", "", "shorthand for --out")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: pcapsentry [flags] <capture.pcap | log.har | log.jsonl>\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("expected exactly one input file argument")
	}
	path := fs.Arg(0)

	threshold, ok := detect.ParseSeverity(minSev)
	if !ok {
		return fmt.Errorf("invalid --min-severity %q", minSev)
	}
	fmtSel, ok := source.ParseFormat(format)
	if !ok {
		return fmt.Errorf("invalid --format %q", format)
	}

	model, err := source.Load(path, fmtSel)
	if err != nil {
		return err
	}

	cfg := detect.DefaultConfig()
	cfg.Redact = redact
	if intelP != "" {
		var paths []string
		for _, p := range strings.Split(intelP, ",") {
			if p = strings.TrimSpace(p); p != "" {
				paths = append(paths, p)
			}
		}
		feed, err := intel.Load(paths...)
		if err != nil {
			return err
		}
		cfg.Intel = feed
		fmt.Fprintf(os.Stderr, "pcapsentry: loaded %d threat-intel indicator(s) from %d file(s)\n", feed.Count(), len(feed.Sources()))
	}
	findings := detect.Run(model, cfg)
	filtered := findings[:0:0]
	for _, f := range findings {
		if f.Severity >= threshold {
			filtered = append(filtered, f)
		}
	}

	// IOC export. "-" means IOCs only (to stdout); a path writes CSV alongside
	// the normal report.
	if iocPath == "-" {
		return report.IOCs(os.Stdout, filtered)
	}
	if iocPath != "" {
		f, err := os.Create(iocPath)
		if err != nil {
			return err
		}
		if err := report.IOCs(f, filtered); err != nil {
			f.Close()
			return err
		}
		f.Close()
	}

	out := os.Stdout
	if outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}

	if asJSON {
		return report.JSON(out, model, filtered)
	}
	color := !noColor && outPath == "" && isTerminal(out)
	report.Terminal(out, model, filtered, color)
	return nil
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
