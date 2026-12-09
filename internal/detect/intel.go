package detect

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"pcapsentry/internal/traffic"
)

// intelDetector correlates observed domains and IPs against a local
// threat-intel feed (see internal/intel). A hit means the capture talked to, or
// resolved, something on a curated known-bad list — a high-confidence signal.
// It no-ops when no feed is configured.
type intelDetector struct{ cfg Config }

func (intelDetector) Name() string { return "intel" }

func (d *intelDetector) Detect(m *traffic.Model) []Finding {
	feed := d.cfg.Intel
	if feed == nil || feed.Empty() {
		return nil
	}

	type agg struct {
		indicator   string
		kind        string              // "domain" | "ip"
		observed    map[string]struct{} // actual observed values that matched
		where       map[string]struct{} // dns | tls-sni | http | flow | dns-answer
		clients     map[string]struct{}
		count       int
		first, last time.Time
	}
	byKey := map[string]*agg{}
	get := func(kind, ind string) *agg {
		key := kind + "|" + ind
		a := byKey[key]
		if a == nil {
			a = &agg{indicator: ind, kind: kind,
				observed: map[string]struct{}{}, where: map[string]struct{}{}, clients: map[string]struct{}{}}
			byKey[key] = a
		}
		return a
	}
	domainHit := func(host, client, where string, ts time.Time) {
		if ind, ok := feed.MatchDomain(host); ok {
			a := get("domain", ind)
			a.count++
			a.observed[strings.ToLower(strings.TrimSpace(host))] = struct{}{}
			a.where[where] = struct{}{}
			if client != "" {
				a.clients[client] = struct{}{}
			}
			a.first, a.last = fold(a.first, a.last, ts, ts)
		}
	}
	ipHit := func(ip net.IP, client, where string, ts time.Time) {
		if ind, ok := feed.MatchIP(ip); ok {
			a := get("ip", ind)
			a.count++
			a.observed[ip.String()] = struct{}{}
			a.where[where] = struct{}{}
			if client != "" {
				a.clients[client] = struct{}{}
			}
			a.first, a.last = fold(a.first, a.last, ts, ts)
		}
	}

	for _, q := range m.DNS {
		domainHit(q.Name, ipStr(q.SrcIP), "dns", q.Time)
		for _, ans := range q.Answers {
			if ip := net.ParseIP(ans); ip != nil {
				ipHit(ip, ipStr(q.SrcIP), "dns-answer", q.Time)
			}
		}
	}
	for _, t := range m.TLS {
		domainHit(t.SNI, ipStr(t.SrcIP), "tls-sni", t.Time)
		ipHit(t.DstIP, ipStr(t.SrcIP), "tls", t.Time)
	}
	for _, ex := range m.Exchanges {
		domainHit(ex.Host, ipStr(ex.Client), "http", ex.Time)
		ipHit(ex.Server, ipStr(ex.Client), "http", ex.Time)
	}
	for _, fl := range m.Flows {
		ipHit(fl.AIP, "", "flow", fl.Start)
		ipHit(fl.BIP, "", "flow", fl.Start)
	}

	var out []Finding
	for _, a := range byKey {
		observed := sortedSet(a.observed)
		where := sortedSet(a.where)
		f := finding(d.Name(), CatIntel, High,
			"Known-bad indicator contacted",
			fmt.Sprintf("Observed %s %q matched a threat-intel feed entry (%s) — seen via %s.",
				a.kind, strings.Join(observed, ", "), a.indicator, strings.Join(where, ", ")))
		f.FirstSeen, f.LastSeen = a.first, a.last
		if a.kind == "ip" {
			f.Dst = a.indicator
		} else if len(observed) > 0 {
			f.Dst = observed[0]
		}
		if len(a.clients) > 0 {
			f.Src = sortedSet(a.clients)[0]
		}
		f.Evidence = []string{
			"feed entry: " + a.indicator,
			fmt.Sprintf("observed: %s", truncate(strings.Join(observed, ", "), 160)),
			fmt.Sprintf("seen in: %s (%d time(s))", strings.Join(where, ", "), a.count),
		}
		if len(a.clients) > 0 {
			f.Evidence = append(f.Evidence, "internal host(s): "+truncate(strings.Join(sortedSet(a.clients), ", "), 120))
		}
		for _, v := range observed {
			f.Indicators = append(f.Indicators, Indicator{Type: a.kind, Value: v})
		}
		if m.Source == "pcap" {
			f.WiresharkFilter = intelFilter(a.kind, observed)
		}
		f.Recommendation = "Treat the internal host(s) as potentially compromised: isolate, block the indicator at the perimeter, and pivot on this IOC across the environment and other captures."
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dst != out[j].Dst {
			return out[i].Dst < out[j].Dst
		}
		return out[i].Description < out[j].Description
	})
	return out
}

func intelFilter(kind string, observed []string) string {
	if len(observed) == 0 {
		return ""
	}
	if kind == "ip" {
		return fmt.Sprintf("ip.addr == %s", observed[0])
	}
	d := observed[0]
	return fmt.Sprintf("dns.qry.name contains %q || tls.handshake.extensions_server_name contains %q || http.host contains %q", d, d, d)
}

func sortedSet(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
