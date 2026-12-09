package detect

import (
	"fmt"
	"sort"
	"time"

	"pcapsentry/internal/traffic"
)

// dlpDetector (Phase 2) flags secrets and PII being sent TO an AI service in
// request bodies or Authorization headers — the "someone pasted the prod .env /
// a customer record into ChatGPT" case. It only runs on decrypted sources,
// since TLS hides request bodies on the wire.
type dlpDetector struct{ cfg Config }

func (dlpDetector) Name() string { return "dlp" }

func (d *dlpDetector) Detect(m *traffic.Model) []Finding {
	type agg struct {
		provider    string
		client      string
		kinds       map[string]Severity // kind -> severity
		samples     map[string]string   // kind -> masked sample
		count       int
		first, last time.Time
	}
	byKey := map[string]*agg{}

	for _, ex := range m.Exchanges {
		provider, ok := providerFor(ex.Host)
		if !ok {
			continue // DLP scope: traffic to known AI providers
		}
		// Scan the request body and any Authorization header value.
		text := ex.ReqBody
		if ex.ReqHeaders != nil {
			if auth := ex.ReqHeaders["Authorization"]; auth != "" {
				text += "\n" + auth
			}
		}
		matches := findSensitive(text)
		if len(matches) == 0 {
			continue
		}
		client := ipStr(ex.Client)
		key := client + "|" + provider
		a := byKey[key]
		if a == nil {
			a = &agg{provider: provider, client: client, kinds: map[string]Severity{}, samples: map[string]string{}}
			byKey[key] = a
		}
		a.count++
		a.first, a.last = fold(a.first, a.last, ex.Time, ex.Time)
		for _, mt := range matches {
			if mt.Sev > a.kinds[mt.Kind] {
				a.kinds[mt.Kind] = mt.Sev
			}
			if _, seen := a.samples[mt.Kind]; !seen {
				a.samples[mt.Kind] = maskToken(mt.Value)
			}
		}
	}

	var out []Finding
	for _, a := range byKey {
		sev := Medium
		for _, s := range a.kinds {
			if s > sev {
				sev = s
			}
		}
		kinds := make([]string, 0, len(a.kinds))
		for k := range a.kinds {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)

		f := finding(d.Name(), CatDLP, sev,
			"Sensitive data sent to AI service",
			fmt.Sprintf("%s sent %s (%s) to %s in request content — possible secret/PII leakage via an AI service.",
				orUnknown(a.client), plural(a.count, "request", "requests"), joinStrings(kinds), a.provider))
		f.Technique = techAILeak
		f.Src, f.Dst = a.client, a.provider
		f.FirstSeen, f.LastSeen = a.first, a.last
		for _, k := range kinds {
			// Masked sample only — never echo the raw secret into a report.
			f.Evidence = append(f.Evidence, fmt.Sprintf("%s: %s", k, a.samples[k]))
		}
		f.Recommendation = "Confirm whether this data should ever reach an AI provider; rotate any exposed credentials, notify data owners, and enforce DLP/egress controls on AI endpoints."
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Dst < out[j].Dst
	})
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func joinStrings(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
