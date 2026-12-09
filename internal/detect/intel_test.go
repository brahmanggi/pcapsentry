package detect

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pcapsentry/internal/intel"
	"pcapsentry/internal/traffic"
)

func loadTestFeed(t *testing.T) *intel.Feed {
	t.Helper()
	fp := filepath.Join(t.TempDir(), "feed.txt")
	if err := os.WriteFile(fp, []byte("evil-c2.example\n203.0.113.10\n198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := intel.Load(fp)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestIntelDetectorMatches(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Intel = loadTestFeed(t)
	m := &traffic.Model{
		Source: "proxy-jsonl",
		DNS: []traffic.DNSQuery{
			{Time: time.Now(), SrcIP: net.ParseIP("10.0.0.5"), Name: "login.evil-c2.example"},
		},
		Exchanges: []traffic.HTTPExchange{
			{Time: time.Now(), Client: net.ParseIP("10.0.0.5"), Server: net.ParseIP("198.51.100.42"), Host: "cdn.example"},
		},
	}
	findings := Run(m, cfg)
	if !hasTitle(findings, "Known-bad indicator contacted") {
		t.Fatal("expected an intel finding for the known-bad domain/IP")
	}
	// Expect two intel findings: one domain hit, one CIDR IP hit.
	n := 0
	for _, f := range findings {
		if f.Category == CatIntel {
			n++
		}
	}
	if n != 2 {
		t.Errorf("expected 2 intel findings (domain + ip), got %d", n)
	}
}

func TestIntelDetectorNoFeedIsNoop(t *testing.T) {
	m := &traffic.Model{
		Source: "proxy-jsonl",
		DNS:    []traffic.DNSQuery{{Time: time.Now(), Name: "login.evil-c2.example"}},
	}
	for _, f := range Run(m, DefaultConfig()) { // no feed configured
		if f.Category == CatIntel {
			t.Fatal("intel detector must not fire without a feed")
		}
	}
}
