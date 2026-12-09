// Command pcapsentry analyzes a pcap/pcapng capture for signs of AI-service
// abuse and other cyberattacks (scans, floods, brute force, ARP spoofing, DNS
// tunneling, exfiltration, C2 beaconing, DGA domains, and statistical
// anomalies), then prints a report to the terminal or as JSON.
package main

import (
	"flag"
	"fmt"
	"os"

	"pcapsentry/internal/capture"
	"pcapsentry/internal/detect"
	"pcapsentry/internal/report"
)

func main() {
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
	)
	fs := flag.NewFlagSet("pcapsentry", flag.ContinueOnError)
	fs.BoolVar(&asJSON, "json", false, "output findings as JSON")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI colors in terminal output")
	fs.StringVar(&minSev, "min-severity", "info", "minimum severity to report: info|low|medium|high|critical")
	fs.StringVar(&outPath, "out", "", "write output to a file instead of stdout")
	fs.StringVar(&outPath, "o", "", "shorthand for --out")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: pcapsentry [flags] <capture.pcap>\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("expected exactly one capture file argument")
	}
	path := fs.Arg(0)

	threshold, ok := detect.ParseSeverity(minSev)
	if !ok {
		return fmt.Errorf("invalid --min-severity %q", minSev)
	}

	if err := capture.ReadDirCheck(path); err != nil {
		return err
	}
	capt, err := capture.Load(path)
	if err != nil {
		return err
	}

	findings := detect.Run(capt, detect.DefaultConfig())
	filtered := findings[:0:0]
	for _, f := range findings {
		if f.Severity >= threshold {
			filtered = append(filtered, f)
		}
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
		return report.JSON(out, capt, filtered)
	}
	color := !noColor && outPath == "" && isTerminal(out)
	report.Terminal(out, capt, filtered, color)
	return nil
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
