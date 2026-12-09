package netutil

import (
	"net"
	"testing"
)

func TestIsPrivate(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":    true,
		"172.16.5.4":  true,
		"192.168.1.1": true,
		"100.64.0.1":  true,
		"127.0.0.1":   true,
		"8.8.8.8":     false,
		"203.0.113.9": false,
	}
	for s, want := range cases {
		if got := IsPrivate(net.ParseIP(s)); got != want {
			t.Errorf("IsPrivate(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestEntropyOrdering(t *testing.T) {
	low := Entropy("aaaaaaaa")
	high := Entropy("xz4k9qm2p7vr")
	if high <= low {
		t.Errorf("expected random string entropy (%.2f) > repeated (%.2f)", high, low)
	}
	if Entropy("") != 0 {
		t.Error("empty string should have zero entropy")
	}
}

func TestRegisteredDomainAndLabel(t *testing.T) {
	if got := RegisteredDomain("a.b.example.com"); got != "example.com" {
		t.Errorf("RegisteredDomain = %q", got)
	}
	if got := RegisteredDomain("example.com"); got != "example.com" {
		t.Errorf("RegisteredDomain = %q", got)
	}
	if got := LongestLabel("ab.abcdef.xy"); got != 6 {
		t.Errorf("LongestLabel = %d, want 6", got)
	}
}
