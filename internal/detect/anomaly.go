package detect

import (
	"fmt"
	"math"
	"sort"

	"pcapsentry/internal/traffic"
)

type anomalyDetector struct{ cfg Config }

func (anomalyDetector) Name() string { return "anomaly" }

// commonPorts are well-known service ports we don't consider "rare".
var commonPorts = map[uint16]struct{}{
	20: {}, 21: {}, 22: {}, 23: {}, 25: {}, 53: {}, 67: {}, 68: {}, 80: {}, 110: {},
	123: {}, 143: {}, 161: {}, 389: {}, 443: {}, 445: {}, 465: {}, 514: {}, 587: {},
	636: {}, 993: {}, 995: {}, 1433: {}, 3306: {}, 3389: {}, 5432: {}, 5900: {},
	8080: {}, 8443: {}, 8000: {}, 53531: {},
}

func (d *anomalyDetector) Detect(c *traffic.Model) []Finding {
	var out []Finding
	out = append(out, d.volumeOutliers(c)...)
	out = append(out, d.fanOut(c)...)
	out = append(out, d.rarePorts(c)...)
	return out
}

// volumeOutliers flags flows whose byte count is a strong statistical outlier
// (> mean + 3*stddev) relative to the whole capture.
func (d *anomalyDetector) volumeOutliers(c *traffic.Model) []Finding {
	if len(c.Flows) < 20 {
		return nil // too few flows for the statistic to mean anything
	}
	sizes := make([]float64, len(c.Flows))
	for i, f := range c.Flows {
		sizes[i] = float64(f.Bytes)
	}
	mean, cv := meanCV(sizes)
	std := cv * mean
	if std == 0 {
		return nil
	}
	threshold := mean + 3*std
	var out []Finding
	for _, f := range c.Flows {
		if float64(f.Bytes) <= threshold {
			continue
		}
		z := (float64(f.Bytes) - mean) / std
		fn := finding(d.Name(), CatAnomaly, Low,
			"Traffic volume outlier",
			fmt.Sprintf("Flow %s:%d → %s:%d moved %s, %.1f standard deviations above the capture average.",
				f.AIP, f.APort, f.BIP, f.BPort, humanBytes(f.Bytes), z))
		fn.Src = fmt.Sprintf("%s:%d", f.AIP, f.APort)
		fn.Dst = fmt.Sprintf("%s:%d", f.BIP, f.BPort)
		fn.FirstSeen, fn.LastSeen = f.Start, f.End
		fn.Evidence = []string{
			fmt.Sprintf("flow bytes: %s", humanBytes(f.Bytes)),
			fmt.Sprintf("capture mean flow: %s", humanBytes(int64(mean))),
			fmt.Sprintf("z-score: %.1f", z),
		}
		fn.WiresharkFilter = fmt.Sprintf("ip.addr==%s && ip.addr==%s", f.AIP, f.BIP)
		fn.Recommendation = "Confirm this large transfer is expected; unexpected bulk transfers can indicate exfiltration or misconfiguration."
		out = append(out, fn)
	}
	// c.Flows is already sorted by bytes descending, so these are largest-first;
	// keep only the few largest to avoid noise.
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// fanOut flags a single source talking to an unusually large number of distinct
// destination hosts (worm/scan/sweep behaviour).
func (d *anomalyDetector) fanOut(c *traffic.Model) []Finding {
	hosts := map[string]map[string]struct{}{}
	for _, f := range c.Flows {
		src := f.AIP.String()
		if hosts[src] == nil {
			hosts[src] = map[string]struct{}{}
		}
		hosts[src][f.BIP.String()] = struct{}{}
	}
	var out []Finding
	for src, dsts := range hosts {
		if len(dsts) < d.cfg.FanOutDistinctHosts {
			continue
		}
		f := finding(d.Name(), CatAnomaly, Medium,
			"High connection fan-out",
			fmt.Sprintf("%s initiated connections to %d distinct hosts — unusually high fan-out (sweep, worm, or scanner).", src, len(dsts)))
		f.Src = src
		f.Evidence = []string{fmt.Sprintf("distinct destination hosts: %d", len(dsts))}
		f.WiresharkFilter = fmt.Sprintf("ip.src==%s", src)
		f.Indicators = []Indicator{{Type: "ip", Value: src}}
		f.Recommendation = "Determine whether this host is a legitimate scanner/proxy; if not, isolate and inspect it."
		out = append(out, f)
	}
	return out
}

// rarePorts reports the set of non-standard high ports seen only a handful of
// times — a low-signal hint worth a glance, emitted as a single INFO finding.
func (d *anomalyDetector) rarePorts(c *traffic.Model) []Finding {
	counts := map[uint16]int{}
	for _, f := range c.Flows {
		p := f.BPort
		if p <= 1024 {
			continue
		}
		if _, ok := commonPorts[p]; ok {
			continue
		}
		counts[p]++
	}
	type pc struct {
		port uint16
		n    int
	}
	var rare []pc
	for p, n := range counts {
		if n <= 2 { // seen only once or twice
			rare = append(rare, pc{p, n})
		}
	}
	if len(rare) < 5 {
		return nil
	}
	sort.Slice(rare, func(i, j int) bool { return rare[i].port < rare[j].port })
	var ev []string
	limit := int(math.Min(float64(len(rare)), 15))
	for _, r := range rare[:limit] {
		ev = append(ev, fmt.Sprintf("port %d (%d flow(s))", r.port, r.n))
	}
	f := finding(d.Name(), CatAnomaly, Info,
		"Rarely-used high ports",
		fmt.Sprintf("%d distinct non-standard high ports were each used only once or twice — possibly ephemeral, possibly covert services.", len(rare)))
	f.Evidence = ev
	f.Recommendation = "Cross-check these ports against known applications; unexplained listeners may be backdoors."
	return []Finding{f}
}
