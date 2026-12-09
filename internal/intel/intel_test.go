package intel

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func writeFeed(t *testing.T, body string) string {
	t.Helper()
	fp := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(fp, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestLoadAndMatch(t *testing.T) {
	fp := writeFeed(t, `
# comment
evil-c2.example
bad.test,malware,2026        # first field only
203.0.113.10
198.51.100.0/24   ; a range
http://malware.example/x     # URL -> host
*.phishing.example           ; wildcard -> apex
`)
	f, err := Load(fp)
	if err != nil {
		t.Fatal(err)
	}
	if f.Empty() || f.Count() != 6 {
		t.Fatalf("expected 6 indicators, got %d", f.Count())
	}

	// Domain: exact and subdomain (suffix) matches.
	for _, h := range []string{"evil-c2.example", "api.evil-c2.example", "bad.test", "malware.example", "phishing.example", "www.phishing.example"} {
		if _, ok := f.MatchDomain(h); !ok {
			t.Errorf("expected domain match for %q", h)
		}
	}
	if _, ok := f.MatchDomain("notevil.example"); ok {
		t.Error("unrelated domain should not match")
	}
	// Guard against a naive suffix bug: "evil-c2.example" must not match "c2.example".
	if _, ok := f.MatchDomain("c2.example"); ok {
		t.Error("partial-label suffix should not match")
	}

	// IP: exact and CIDR membership.
	if _, ok := f.MatchIP(net.ParseIP("203.0.113.10")); !ok {
		t.Error("exact IP should match")
	}
	if _, ok := f.MatchIP(net.ParseIP("198.51.100.42")); !ok {
		t.Error("IP within CIDR should match")
	}
	if _, ok := f.MatchIP(net.ParseIP("8.8.8.8")); ok {
		t.Error("unrelated IP should not match")
	}
}

func TestNilAndEmptyFeed(t *testing.T) {
	var f *Feed
	if !f.Empty() || f.Count() != 0 {
		t.Error("nil feed should be empty")
	}
	if _, ok := f.MatchDomain("x.com"); ok {
		t.Error("nil feed should not match")
	}
	if _, ok := f.MatchIP(net.ParseIP("1.1.1.1")); ok {
		t.Error("nil feed should not match")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Error("expected error for missing feed file")
	}
}
