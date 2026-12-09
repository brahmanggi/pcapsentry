package detect

import (
	"regexp"
	"strings"
)

// This file is the shared sensitive-data engine used by the DLP and
// response-side detectors, and by redaction. It recognises common secret and
// PII shapes in text, reports them with a severity, and can mask or scrub them
// so reports never themselves leak the data they flag.

type sensitivePattern struct {
	kind string
	sev  Severity
	re   *regexp.Regexp
	luhn bool // if set, only count matches that pass the Luhn checksum
}

// Patterns are ordered most-specific first. RE2 (no backreferences) throughout.
var sensitivePatterns = []sensitivePattern{
	{"private-key", Critical, regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`), false},
	{"aws-access-key", Critical, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), false},
	{"gcp-api-key", High, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), false},
	{"github-token", Critical, regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), false},
	{"slack-token", High, regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), false},
	{"openai-key", Critical, regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b`), false},
	{"jwt", High, regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`), false},
	{"ssn", High, regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), false},
	{"credit-card", High, regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`), true},
	{"email", Medium, regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), false},
}

type sensitiveMatch struct {
	Kind  string
	Value string
	Sev   Severity
}

// findSensitive returns the distinct sensitive values in s. Credit-card matches
// are Luhn-validated to cut false positives. Each (kind,value) is reported once.
func findSensitive(s string) []sensitiveMatch {
	var out []sensitiveMatch
	seen := map[string]bool{}
	for _, p := range sensitivePatterns {
		for _, m := range p.re.FindAllString(s, -1) {
			if p.luhn && !luhnValid(m) {
				continue
			}
			key := p.kind + "|" + m
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, sensitiveMatch{Kind: p.kind, Value: m, Sev: p.sev})
		}
	}
	return out
}

// maskToken returns a safe preview of a secret: enough to recognise, not enough
// to use. Reports should always print this, never the raw value.
func maskToken(v string) string {
	v = strings.TrimSpace(v)
	if len(v) <= 8 {
		return "****"
	}
	return v[:4] + strings.Repeat("*", 4) + v[len(v)-2:]
}

// redactText replaces every sensitive value in s with [REDACTED:kind], for use
// when --redact is set. It masks broadly (no Luhn gate) to err toward safety.
func redactText(s string) string {
	for _, p := range sensitivePatterns {
		kind := p.kind
		s = p.re.ReplaceAllStringFunc(s, func(string) string { return "[REDACTED:" + kind + "]" })
	}
	return s
}

// luhnValid runs the Luhn checksum over the digits in s.
func luhnValid(s string) bool {
	var digits []int
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
