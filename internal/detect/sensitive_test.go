package detect

import (
	"strings"
	"testing"
)

func TestFindSensitive(t *testing.T) {
	text := "key AKIAIOSFODNN7EXAMPLE token sk-proj-AbC123456789XYZdef456ghi " +
		"mail bob@example.com ssn 123-45-6789 card 4111 1111 1111 1111"
	got := map[string]bool{}
	for _, m := range findSensitive(text) {
		got[m.Kind] = true
	}
	for _, want := range []string{"aws-access-key", "openai-key", "email", "ssn", "credit-card"} {
		if !got[want] {
			t.Errorf("expected to detect %q in %q", want, text)
		}
	}
}

func TestCreditCardLuhnGate(t *testing.T) {
	// 4111 1111 1111 1111 passes Luhn; 1234 5678 9012 3456 does not.
	if ms := findSensitive("4111111111111111"); len(ms) == 0 {
		t.Error("valid Luhn card should be detected")
	}
	for _, m := range findSensitive("1234567890123456") {
		if m.Kind == "credit-card" {
			t.Error("invalid Luhn number should not be flagged as a credit card")
		}
	}
}

func TestMaskAndRedact(t *testing.T) {
	if m := maskToken("AKIAIOSFODNN7EXAMPLE"); strings.Contains(m, "IOSFODNN") || !strings.Contains(m, "*") {
		t.Errorf("maskToken leaked too much or didn't mask: %q", m)
	}
	red := redactText("my key is AKIAIOSFODNN7EXAMPLE ok")
	if strings.Contains(red, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("redactText left the secret in: %q", red)
	}
	if !strings.Contains(red, "[REDACTED:aws-access-key]") {
		t.Errorf("redactText missing marker: %q", red)
	}
}
