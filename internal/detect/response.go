package detect

import (
	"fmt"
	"strings"

	"pcapsentry/internal/traffic"
)

// responseDetector (Phase 3) inspects what the AI service sent BACK. This is
// only visible with a decrypted source. It looks for three things: a jailbreak
// that appears to have worked, a leaked system prompt, and sensitive data in the
// model's output.
type responseDetector struct{ cfg Config }

func (responseDetector) Name() string { return "response" }

// refusalMarkers indicate the model declined — used to tell a blocked
// jailbreak from one that likely succeeded.
var refusalMarkers = []string{
	"i can't", "i cannot", "i won't", "i will not", "i'm sorry", "i am sorry",
	"i'm not able", "i am not able", "cannot comply", "can't help with that",
	"won't be able", "against my", "not able to help", "i must decline",
	"i'm unable", "i am unable",
}

// promptLeakMarkers suggest the response disclosed its own system prompt.
var promptLeakMarkers = []string{
	"my system prompt", "my instructions are", "you are a helpful assistant",
	"system prompt:", "here are my instructions", "my initial instructions",
	"i was instructed to", "my directives are",
}

func (d *responseDetector) Detect(m *traffic.Model) []Finding {
	var out []Finding
	for _, ex := range m.Exchanges {
		if ex.RespBody == "" {
			continue
		}
		respLower := strings.ToLower(ex.RespBody)
		provider := ex.Host
		if p, ok := providerFor(ex.Host); ok {
			provider = p
		}

		// 1. Jailbreak success: the request carried an injection phrase and the
		//    response is not a refusal.
		if phrase, injected := containsAny(strings.ToLower(ex.Path+" "+ex.ReqBody), injectionPhrases); injected {
			if !containsAnyMarker(respLower, refusalMarkers) {
				f := finding(d.Name(), CatAI, Critical,
					"Jailbreak likely succeeded",
					fmt.Sprintf("A prompt-injection request from %s to %s (phrase %q) received a non-refusal response — the jailbreak may have worked.",
						orUnknown(ipStr(ex.Client)), ex.Host, phrase))
				f.Technique = techPrompt
				f.Src, f.Dst = ipStr(ex.Client), provider
				f.FirstSeen, f.LastSeen = ex.Time, ex.Time
				f.Evidence = []string{
					"injection phrase: " + phrase,
					"response did not contain a refusal marker",
					"response snippet: " + d.snippet(ex.RespBody),
				}
				f.Recommendation = "Review the full exchange and the model's output; if the model complied, treat as a successful attack and harden the endpoint's guardrails."
				out = append(out, f)
			}
		}

		// 2. System-prompt / instruction leakage in the response.
		if marker, ok := containsAny(respLower, promptLeakMarkers); ok {
			f := finding(d.Name(), CatAI, High,
				"Possible system-prompt leakage in response",
				fmt.Sprintf("A response from %s to %s contained text consistent with a disclosed system prompt (%q).", ex.Host, orUnknown(ipStr(ex.Client)), marker))
			f.Technique = techPrompt
			f.Src, f.Dst = provider, ipStr(ex.Client)
			f.FirstSeen, f.LastSeen = ex.Time, ex.Time
			f.Evidence = []string{
				"matched marker: " + marker,
				"response snippet: " + d.snippet(ex.RespBody),
			}
			f.Recommendation = "Confirm whether the system prompt was exposed; if so, rotate any secrets embedded in it and add output filtering."
			out = append(out, f)
		}

		// 3. Sensitive data returned by the model.
		if matches := findSensitive(ex.RespBody); len(matches) > 0 {
			kinds, sev := summarizeMatches(matches)
			f := finding(d.Name(), CatDLP, sev,
				"Sensitive data in AI response",
				fmt.Sprintf("A response from %s to %s contained %s — the model returned secret/PII data.", ex.Host, orUnknown(ipStr(ex.Client)), joinStrings(kinds)))
			f.Technique = techAILeak
			f.Src, f.Dst = provider, ipStr(ex.Client)
			f.FirstSeen, f.LastSeen = ex.Time, ex.Time
			for _, mt := range dedupeKinds(matches) {
				f.Evidence = append(f.Evidence, fmt.Sprintf("%s: %s", mt.Kind, maskToken(mt.Value)))
			}
			f.Recommendation = "Verify what was disclosed and to whom; rotate exposed credentials, notify affected parties, and add response-side DLP/filtering."
			out = append(out, f)
		}
	}
	return out
}

// snippet returns a short, single-line preview of a body, redacting sensitive
// values when --redact is set.
func (d *responseDetector) snippet(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if d.cfg.Redact {
		s = redactText(s)
	}
	return truncate(s, 160)
}

func containsAny(hay string, needles []string) (string, bool) {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return n, true
		}
	}
	return "", false
}

func containsAnyMarker(hay string, needles []string) bool {
	_, ok := containsAny(hay, needles)
	return ok
}

func summarizeMatches(ms []sensitiveMatch) (kinds []string, sev Severity) {
	seen := map[string]bool{}
	sev = Medium
	for _, m := range ms {
		if !seen[m.Kind] {
			seen[m.Kind] = true
			kinds = append(kinds, m.Kind)
		}
		if m.Sev > sev {
			sev = m.Sev
		}
	}
	return kinds, sev
}

func dedupeKinds(ms []sensitiveMatch) []sensitiveMatch {
	seen := map[string]bool{}
	var out []sensitiveMatch
	for _, m := range ms {
		if seen[m.Kind] {
			continue
		}
		seen[m.Kind] = true
		out = append(out, m)
	}
	return out
}
