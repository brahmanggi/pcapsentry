package detect

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"pcapsentry/internal/netutil"
	"pcapsentry/internal/traffic"
)

type aiDetector struct{ cfg Config }

func (aiDetector) Name() string { return "ai" }

// aiProviders maps a hostname substring to a human label. Matching is by
// substring so subdomains (e.g. api.openai.com, oai.azure.com) are caught.
var aiProviders = []struct{ match, name string }{
	{"openai.com", "OpenAI"},
	{"openai.azure.com", "Azure OpenAI"},
	{"anthropic.com", "Anthropic"},
	{"claude.ai", "Anthropic (Claude)"},
	{"generativelanguage.googleapis.com", "Google Gemini"},
	{"aiplatform.googleapis.com", "Google Vertex AI"},
	{"bedrock", "AWS Bedrock"},
	{"cohere.ai", "Cohere"},
	{"cohere.com", "Cohere"},
	{"mistral.ai", "Mistral"},
	{"api.groq.com", "Groq"},
	{"perplexity.ai", "Perplexity"},
	{"api.x.ai", "xAI (Grok)"},
	{"huggingface.co", "Hugging Face"},
	{"replicate.com", "Replicate"},
	{"together.ai", "Together AI"},
	{"together.xyz", "Together AI"},
	{"deepseek.com", "DeepSeek"},
	{"api.deepinfra.com", "DeepInfra"},
	{"openrouter.ai", "OpenRouter"},
	{"stability.ai", "Stability AI"},
	{"elevenlabs.io", "ElevenLabs"},
}

// injectionPhrases are strings whose presence in a request suggests a
// prompt-injection or jailbreak attempt aimed at an LLM-backed service.
var injectionPhrases = []string{
	"ignore previous instructions",
	"ignore all previous",
	"disregard previous",
	"disregard all previous",
	"forget your instructions",
	"you are now",
	"act as dan",
	"developer mode",
	"jailbreak",
	"reveal your system prompt",
	"print your instructions",
	"system prompt:",
	"do anything now",
}

func providerFor(host string) (string, bool) {
	host = strings.ToLower(host)
	for _, p := range aiProviders {
		if strings.Contains(host, p.match) {
			return p.name, true
		}
	}
	return "", false
}

func (d *aiDetector) Detect(m *traffic.Model) []Finding {
	var out []Finding
	out = append(out, d.aiTraffic(m)...)
	out = append(out, d.promptInjection(m)...)
	return out
}

// aiTraffic correlates SNI / DNS / HTTP hostnames with known AI providers and
// estimates how much data left for each — from flow bytes (pcap) and from
// request-body sizes (decrypted log sources).
func (d *aiDetector) aiTraffic(m *traffic.Model) []Finding {
	type agg struct {
		provider    string
		clients     map[string]struct{}
		hits        int
		hostnames   map[string]struct{}
		dstIPs      map[string]struct{}
		reqBytes    int64 // sum of request-body bytes (log sources)
		first, last time.Time
	}
	byProvider := map[string]*agg{}

	get := func(provider string) *agg {
		a := byProvider[provider]
		if a == nil {
			a = &agg{provider: provider, clients: map[string]struct{}{}, hostnames: map[string]struct{}{}, dstIPs: map[string]struct{}{}}
			byProvider[provider] = a
		}
		return a
	}
	note := func(provider, host, clientIP, dstIP string, ts time.Time) {
		a := get(provider)
		a.hits++
		a.first, a.last = fold(a.first, a.last, ts, ts)
		if clientIP != "" {
			a.clients[clientIP] = struct{}{}
		}
		if host != "" {
			a.hostnames[host] = struct{}{}
		}
		if dstIP != "" {
			a.dstIPs[dstIP] = struct{}{}
		}
	}

	for _, t := range m.TLS {
		if p, ok := providerFor(t.SNI); ok {
			note(p, t.SNI, ipStr(t.SrcIP), ipStr(t.DstIP), t.Time)
		}
	}
	for _, q := range m.DNS {
		if q.IsResponse {
			continue
		}
		if p, ok := providerFor(q.Name); ok {
			note(p, q.Name, ipStr(q.SrcIP), "", q.Time)
		}
	}
	for _, ex := range m.Exchanges {
		if p, ok := providerFor(ex.Host); ok {
			note(p, ex.Host, ipStr(ex.Client), ipStr(ex.Server), ex.Time)
			get(p).reqBytes += int64(len(ex.ReqBody))
		}
	}
	if len(byProvider) == 0 {
		return nil
	}

	// Estimate outbound bytes to each provider's resolved dst IPs (pcap flows).
	outboundTo := map[string]int64{}
	for _, f := range m.Flows {
		if netutil.IsPrivate(f.AIP) && !netutil.IsPrivate(f.BIP) {
			outboundTo[f.BIP.String()] += f.BytesAtoB
		} else if netutil.IsPrivate(f.BIP) && !netutil.IsPrivate(f.AIP) {
			outboundTo[f.AIP.String()] += f.BytesBtoA
		}
	}

	var out []Finding
	for _, a := range byProvider {
		var upload int64
		for ip := range a.dstIPs {
			upload += outboundTo[ip]
		}
		if upload == 0 {
			upload = a.reqBytes // log source: use request-body volume
		}
		sev := Info
		desc := fmt.Sprintf("%d client(s)/request(s) to %s.", maxInt(len(a.clients), 1), a.provider)
		if upload > 1<<20 {
			sev = Medium
			desc = fmt.Sprintf("%s of request data was sent to %s — review for sensitive-data leakage via AI services.",
				humanBytes(upload), a.provider)
		}
		if a.hits >= 100 {
			if sev < Low {
				sev = Low
			}
			desc += fmt.Sprintf(" High request volume (%d) suggests automated/agent traffic.", a.hits)
		}
		f := finding(d.Name(), CatAI, sev, "AI/LLM service traffic", desc)
		f.Dst = a.provider
		f.FirstSeen, f.LastSeen = a.first, a.last
		if sev >= Medium {
			f.Technique = techAILeak
		}
		f.Evidence = []string{
			fmt.Sprintf("requests observed: %d", a.hits),
			fmt.Sprintf("client hosts: %d", len(a.clients)),
			"hostnames: " + truncate(joinSet(a.hostnames, 5), 120),
		}
		if upload > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("estimated data to provider: %s", humanBytes(upload)))
		}
		for _, h := range sortedKeys(a.hostnames) {
			f.Indicators = append(f.Indicators, Indicator{Type: "domain", Value: h})
		}
		if m.Source == "pcap" && len(a.hostnames) > 0 {
			f.WiresharkFilter = fmt.Sprintf("tls.handshake.extensions_server_name contains %q", sortedKeys(a.hostnames)[0])
		}
		f.Recommendation = "Confirm this AI usage is sanctioned and that no secrets/PII are being sent; apply DLP policy to AI endpoints."
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dst < out[j].Dst })
	return out
}

// promptInjection scans HTTP request paths and bodies for known
// prompt-injection / jailbreak phrases. With decrypted sources it sees real
// request bodies; with pcap it only sees cleartext requests.
func (d *aiDetector) promptInjection(m *traffic.Model) []Finding {
	var out []Finding
	for _, ex := range m.Exchanges {
		hay := strings.ToLower(ex.Path + " " + ex.ReqBody)
		for _, phrase := range injectionPhrases {
			if !strings.Contains(hay, phrase) {
				continue
			}
			provider := ex.Host
			if p, ok := providerFor(ex.Host); ok {
				provider = p
			}
			visibility := "cleartext"
			if ex.Decrypted {
				visibility = "decrypted"
			}
			f := finding(d.Name(), CatAI, High,
				"Prompt-injection / jailbreak payload",
				fmt.Sprintf("A %s request from %s to %s contained a prompt-injection phrase (%q).",
					visibility, orUnknown(ipStr(ex.Client)), ex.Host, phrase))
			f.Technique = techPrompt
			f.Src, f.Dst = ipStr(ex.Client), provider
			f.FirstSeen, f.LastSeen = ex.Time, ex.Time
			f.Evidence = []string{
				"matched phrase: " + phrase,
				"request: " + truncate(ex.Method+" "+ex.Path, 100),
			}
			if ex.ReqBody != "" {
				snip := strings.ReplaceAll(ex.ReqBody, "\n", " ")
				if d.cfg.Redact {
					snip = redactText(snip)
				}
				f.Evidence = append(f.Evidence, "body snippet: "+truncate(snip, 160))
			}
			if !ex.Decrypted { // only locatable in a pcap when it was cleartext
				f.WiresharkFilter = fmt.Sprintf("http contains %q", phrase)
			}
			if ex.Host != "" {
				f.Indicators = append(f.Indicators, Indicator{Type: "domain", Value: ex.Host})
			}
			if ip := ipStr(ex.Client); ip != "" {
				f.Indicators = append(f.Indicators, Indicator{Type: "ip", Value: ip})
			}
			f.Recommendation = "Investigate the source host and the targeted service; add input filtering / prompt-injection defenses to AI-backed endpoints."
			out = append(out, f)
			break // one finding per request
		}
	}
	return out
}

func ipStr(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown client"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func joinSet(set map[string]struct{}, n int) string {
	keys := sortedKeys(set)
	if len(keys) > n {
		keys = keys[:n]
	}
	return strings.Join(keys, ", ")
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
