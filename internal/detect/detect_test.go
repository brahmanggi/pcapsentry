package detect

import (
	"net"
	"testing"

	"pcapsentry/internal/capture"
)

func TestParseSeverityAndOrdering(t *testing.T) {
	if s, ok := ParseSeverity("HIGH"); !ok || s != High {
		t.Errorf("ParseSeverity(HIGH) = %v,%v", s, ok)
	}
	if _, ok := ParseSeverity("bogus"); ok {
		t.Error("bogus severity should not parse")
	}
	if !(Critical > High && High > Medium && Medium > Low && Low > Info) {
		t.Error("severity constants are not strictly ordered")
	}
}

func TestMeanCV(t *testing.T) {
	// Perfectly regular intervals => coefficient of variation 0.
	_, cv := meanCV([]float64{30, 30, 30, 30})
	if cv != 0 {
		t.Errorf("constant intervals should give cv 0, got %.3f", cv)
	}
	mean, cv2 := meanCV([]float64{10, 20, 30})
	if mean != 20 {
		t.Errorf("mean = %.1f, want 20", mean)
	}
	if cv2 <= 0 {
		t.Error("varying intervals should give positive cv")
	}
}

// TestPortScanEndToEnd drives the real detector seam against a hand-built
// Capture: one source reaching 25 distinct ports must produce a Port scan.
func TestPortScanEndToEnd(t *testing.T) {
	src := net.ParseIP("10.0.0.5")
	dst := net.ParseIP("10.0.0.1")
	c := &capture.Capture{Path: "test", Packets: 25}
	for p := 0; p < 25; p++ {
		c.Flows = append(c.Flows, &capture.Flow{
			Proto: "TCP", AIP: src, APort: uint16(40000 + p),
			BIP: dst, BPort: uint16(100 + p), Packets: 1, SynCount: 1,
		})
	}
	findings := Run(c, DefaultConfig())
	if !hasTitle(findings, "Port scan") {
		t.Fatalf("expected a Port scan finding, got %d findings", len(findings))
	}
}

func hasTitle(fs []Finding, title string) bool {
	for _, f := range fs {
		if f.Title == title {
			return true
		}
	}
	return false
}
