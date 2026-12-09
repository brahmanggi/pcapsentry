package detect

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"pcapsentry/internal/capture"
	"pcapsentry/internal/netutil"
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

// injectionPhrases are strings whose presence in a cleartext request suggests a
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

func (d *aiDetector) Detect(c *capture.Capture) []Finding {
	var out []Finding
	out = append(out, d.aiTraffic(c)...)
	out = append(out, d.promptInjection(c)...)
	return out
}

// aiTraffic correlates SNI / DNS / HTTP hostnames with known AI providers, then
// joins against flows to estimate how much data left for each provider.
func (d *aiDetector) aiTraffic(c *capture.Capture) []Finding {
	type agg struct {
		provider  string
		clients   map[string]struct{}
		hits      int
		hostnames map[string]struct{}
		dstIPs    map[string]struct{}
	}
	byProvider := map[string]*agg{}

	note := func(provider, host, clientIP, dstIP string) {
		a := byProvider[provider]
		if a == nil {
			a = &agg{provider: provider, clients: map[string]struct{}{}, hostnames: map[string]struct{}{}, dstIPs: map[string]struct{}{}}
			byProvider[provider] = a
		}
		a.hits++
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

	for _, t := range c.TLS {
		if p, ok := providerFor(t.SNI); ok {
			note(p, t.SNI, ipStr(t.SrcIP), ipStr(t.DstIP))
		}
	}
	for _, q := range c.DNS {
		if q.IsResponse {
			continue
		}
		if p, ok := providerFor(q.Name); ok {
			note(p, q.Name, ipStr(q.SrcIP), "")
		}
	}
	for _, h := range c.HTTP {
		if p, ok := providerFor(h.Host); ok {
			note(p, h.Host, ipStr(h.SrcIP), ipStr(h.DstIP))
		}
	}
	if len(byProvider) == 0 {
		return nil
	}

	// Estimate outbound bytes to each provider's resolved dst IPs.
	outboundTo := map[string]int64{} // dstIP -> outbound bytes from internal hosts
	for _, f := range c.Flows {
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
		sev := Info
		desc := fmt.Sprintf("%d client(s) communicated with %s.", len(a.clients), a.provider)
		// Escalate when a lot of data is flowing out to the AI service, which
		// can indicate data leakage via an AI tool.
		if upload > 1<<20 {
			sev = Medium
			desc = fmt.Sprintf("%d client(s) sent %s of data to %s — review for sensitive-data leakage via AI services.",
				len(a.clients), humanBytes(upload), a.provider)
		}
		// Many requests from one client can indicate automated / agentic use.
		if a.hits >= 100 {
			if sev < Medium {
				sev = Low
			}
			desc += fmt.Sprintf(" High request volume (%d) suggests automated/agent traffic.", a.hits)
		}
		f := finding(d.Name(), CatAI, sev, "AI/LLM service traffic", desc)
		f.Dst = a.provider
		f.Evidence = []string{
			fmt.Sprintf("requests observed: %d", a.hits),
			fmt.Sprintf("client hosts: %d", len(a.clients)),
			"hostnames: " + truncate(joinSet(a.hostnames, 5), 120),
		}
		if upload > 0 {
			f.Evidence = append(f.Evidence, fmt.Sprintf("estimated outbound to provider: %s", humanBytes(upload)))
		}
		f.Recommendation = "Confirm this AI usage is sanctioned and that no secrets/PII are being sent; apply DLP policy to AI endpoints."
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dst < out[j].Dst })
	return out
}

// promptInjection scans cleartext HTTP (request lines and bodies) for known
// prompt-injection / jailbreak phrases.
func (d *aiDetector) promptInjection(c *capture.Capture) []Finding {
	var out []Finding
	for _, h := range c.HTTP {
		hay := strings.ToLower(h.Path + " " + h.Body)
		for _, phrase := range injectionPhrases {
			if strings.Contains(hay, phrase) {
				provider := h.Host
				if p, ok := providerFor(h.Host); ok {
					provider = p
				}
				f := finding(d.Name(), CatAI, High,
					"Prompt-injection / jailbreak payload",
					fmt.Sprintf("A cleartext request from %s to %s contained a prompt-injection phrase (%q).", ipStr(h.SrcIP), h.Host, phrase))
				f.Src, f.Dst = ipStr(h.SrcIP), provider
				f.Evidence = []string{
					"matched phrase: " + phrase,
					"request: " + truncate(h.Method+" "+h.Path, 100),
				}
				if h.Body != "" {
					f.Evidence = append(f.Evidence, "body snippet: "+truncate(strings.ReplaceAll(h.Body, "\n", " "), 120))
				}
				f.Recommendation = "Investigate the source host and the targeted service; add input filtering / prompt-injection defenses to AI-backed endpoints."
				out = append(out, f)
				break // one finding per request
			}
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

func joinSet(set map[string]struct{}, n int) string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > n {
		keys = keys[:n]
	}
	return strings.Join(keys, ", ")
}
