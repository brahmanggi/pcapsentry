package detect

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"pcapsentry/internal/netutil"
	"pcapsentry/internal/traffic"
)

type c2Detector struct{ cfg Config }

func (c2Detector) Name() string { return "c2" }

// abusedTLDs are top-level domains disproportionately used for malware C2.
var abusedTLDs = map[string]struct{}{
	"top": {}, "xyz": {}, "gq": {}, "tk": {}, "ml": {}, "cf": {}, "ga": {},
	"work": {}, "click": {}, "link": {}, "rest": {}, "zip": {}, "mov": {}, "country": {},
}

func (d *c2Detector) Detect(c *traffic.Model) []Finding {
	var out []Finding
	out = append(out, d.beaconing(c)...)
	out = append(out, d.suspiciousDomains(c)...)
	return out
}

// beaconing: repeated connections to the same destination at regular intervals
// (low coefficient of variation in inter-arrival times).
func (d *c2Detector) beaconing(c *traffic.Model) []Finding {
	type agg struct {
		srcIP, dstIP string
		dstPort      uint16
		times        []time.Time
	}
	byPair := map[string]*agg{}
	for _, f := range c.Flows {
		// Only outbound-ish, external destinations are interesting for C2.
		if netutil.IsPrivate(f.BIP) {
			continue
		}
		key := fmt.Sprintf("%s -> %s:%d", f.AIP, f.BIP, f.BPort)
		a := byPair[key]
		if a == nil {
			a = &agg{srcIP: f.AIP.String(), dstIP: f.BIP.String(), dstPort: f.BPort}
			byPair[key] = a
		}
		a.times = append(a.times, f.Start)
	}
	var out []Finding
	for key, a := range byPair {
		ts := a.times
		if len(ts) < d.cfg.BeaconMinConnections {
			continue
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		intervals := make([]float64, 0, len(ts)-1)
		for i := 1; i < len(ts); i++ {
			intervals = append(intervals, ts[i].Sub(ts[i-1]).Seconds())
		}
		mean, cv := meanCV(intervals)
		if mean <= 0 || cv > d.cfg.BeaconMaxCV {
			continue
		}
		desc := fmt.Sprintf("%s connected %d times at a near-constant interval of ~%s (jitter %.0f%%) — a classic C2 beacon pattern.",
			key, len(ts), humanDuration(mean), cv*100)
		f := finding(d.Name(), CatC2, High, "C2 beaconing", desc)
		f.Technique = techWebC2
		parts := strings.SplitN(key, " -> ", 2)
		f.Src, f.Dst = parts[0], parts[1]
		f.FirstSeen, f.LastSeen = ts[0], ts[len(ts)-1]
		f.Evidence = []string{
			fmt.Sprintf("connections: %d", len(ts)),
			fmt.Sprintf("mean interval: %s", humanDuration(mean)),
			fmt.Sprintf("coefficient of variation: %.2f (lower = more regular)", cv),
		}
		f.WiresharkFilter = fmt.Sprintf("ip.src==%s && ip.dst==%s && tcp.dstport==%d", a.srcIP, a.dstIP, a.dstPort)
		f.Indicators = []Indicator{{Type: "ip", Value: a.dstIP}}
		f.Recommendation = "Treat the destination as a suspected C2 endpoint: block it, inspect the source host for implants, and check for persistence."
		out = append(out, f)
	}
	return out
}

// suspiciousDomains: DGA-like (long, high-entropy) names and abused TLDs seen in
// DNS queries or TLS SNI.
func (d *c2Detector) suspiciousDomains(c *traffic.Model) []Finding {
	type hit struct {
		reasons     map[string]struct{}
		entropy     float64
		first, last time.Time
	}
	seen := map[string]*hit{}
	consider := func(name string, ts time.Time) {
		if name == "" {
			return
		}
		dom := netutil.RegisteredDomain(name)
		sld := strings.SplitN(dom, ".", 2)[0]
		tld := ""
		if i := strings.LastIndex(dom, "."); i >= 0 {
			tld = dom[i+1:]
		}
		ent := netutil.Entropy(sld)
		var reasons []string
		if len(sld) >= 10 && ent >= 3.6 {
			reasons = append(reasons, fmt.Sprintf("high-entropy name (%.2f bits, DGA-like)", ent))
		}
		if _, ok := abusedTLDs[tld]; ok {
			reasons = append(reasons, "frequently-abused TLD ."+tld)
		}
		if len(reasons) == 0 {
			return
		}
		h := seen[dom]
		if h == nil {
			h = &hit{reasons: map[string]struct{}{}}
			seen[dom] = h
		}
		h.entropy = ent
		h.first, h.last = fold(h.first, h.last, ts, ts)
		for _, r := range reasons {
			h.reasons[r] = struct{}{}
		}
	}
	for _, q := range c.DNS {
		if !q.IsResponse {
			consider(q.Name, q.Time)
		}
	}
	for _, t := range c.TLS {
		consider(t.SNI, t.Time)
	}

	var out []Finding
	for dom, h := range seen {
		var reasons []string
		for r := range h.reasons {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		sev := Medium
		if len(reasons) > 1 {
			sev = High
		}
		f := finding(d.Name(), CatC2, sev,
			"Suspicious domain (possible C2 / DGA)",
			fmt.Sprintf("Domain %s looks suspicious: %s.", dom, strings.Join(reasons, "; ")))
		f.Technique = techDGA
		f.Dst = dom
		f.FirstSeen, f.LastSeen = h.first, h.last
		f.Evidence = reasons
		f.WiresharkFilter = fmt.Sprintf("dns.qry.name contains %q || tls.handshake.extensions_server_name contains %q", dom, dom)
		f.Indicators = []Indicator{{Type: "domain", Value: dom}}
		f.Recommendation = "Reputation-check the domain, block it if unrecognized, and inspect any host resolving it for malware."
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dst < out[j].Dst })
	return out
}

// meanCV returns the mean and coefficient of variation (stddev/mean) of xs.
func meanCV(xs []float64) (mean, cv float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean = sum / float64(len(xs))
	if mean == 0 {
		return 0, 0
	}
	var variance float64
	for _, x := range xs {
		variance += (x - mean) * (x - mean)
	}
	variance /= float64(len(xs))
	return mean, math.Sqrt(variance) / mean
}

func humanDuration(seconds float64) string {
	d := time.Duration(seconds * float64(time.Second))
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%.1fm", d.Minutes())
	default:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
}
