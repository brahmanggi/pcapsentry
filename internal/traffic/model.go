// Package traffic holds the source-agnostic observed-traffic model that every
// detector consumes. A Source (pcap, HAR, proxy JSONL) populates a Model; the
// detectors never know or care where the data came from. Fields left empty by a
// given source are simply skipped by the detectors that need them.
package traffic

import (
	"net"
	"time"
)

// Model is one analyzed capture or log, whatever its origin.
type Model struct {
	Path      string // input file path, for display
	Source    string // "pcap" | "har" | "proxy-jsonl"
	SHA256    string // hex SHA-256 of the input file, for evidence integrity
	Decrypted bool   // true when request/response bodies are visible

	Start, End time.Time
	Packets    int   // 0 for log sources
	Bytes      int64 // 0 for log sources

	Flows     []*Flow        // populated by pcap; empty for log sources
	DNS       []DNSQuery     // DNS questions/answers (pcap)
	TLS       []TLSHello     // TLS ClientHello SNIs (pcap)
	ARP       []ARPRecord    // ARP sender bindings (pcap)
	Exchanges []HTTPExchange // HTTP request/response pairs (all sources)
}

// Duration is the wall-clock span of the data.
func (m *Model) Duration() time.Duration {
	if m.End.Before(m.Start) {
		return 0
	}
	return m.End.Sub(m.Start)
}

// Observe folds a timestamp into the model's Start/End span.
func (m *Model) Observe(ts time.Time) {
	if ts.IsZero() {
		return
	}
	if m.Start.IsZero() || ts.Before(m.Start) {
		m.Start = ts
	}
	if ts.After(m.End) {
		m.End = ts
	}
}

// TCPFlags is the subset of TCP control flags the detectors care about.
type TCPFlags struct {
	SYN, ACK, FIN, RST, PSH, URG bool
}

// Flow is a bidirectional conversation keyed by its 5-tuple. "A" is the side
// that sent the first packet we saw (the apparent initiator).
type Flow struct {
	Proto string
	AIP   net.IP
	BIP   net.IP
	APort uint16
	BPort uint16

	Packets int
	Bytes   int64

	BytesAtoB int64 // initiator -> responder
	BytesBtoA int64

	SynCount    int
	SynAckCount int
	RstCount    int

	Start time.Time
	End   time.Time
}

// DNSQuery is one DNS question or answer record.
type DNSQuery struct {
	Time       time.Time
	SrcIP      net.IP
	DstIP      net.IP
	Name       string
	QType      string
	IsResponse bool
	Answers    []string
}

// TLSHello is a TLS ClientHello with its extracted SNI server name.
type TLSHello struct {
	Time    time.Time
	SrcIP   net.IP
	DstIP   net.IP
	DstPort uint16
	SNI     string
}

// HTTPExchange is an HTTP request and (when the source has it) its response.
// For pcap it is request-only and cleartext; for proxy/HAR sources it is a full
// decrypted exchange.
type HTTPExchange struct {
	Time        time.Time
	Client      net.IP // request origin (may be nil for log sources)
	Server      net.IP // destination (may be nil)
	ServerPort  uint16
	Host        string
	Method      string
	Path        string
	ReqHeaders  map[string]string
	RespHeaders map[string]string
	ReqBody     string
	RespBody    string
	Status      int
	Decrypted   bool
}

// UserAgent returns the request's User-Agent header, if present.
func (e HTTPExchange) UserAgent() string {
	if e.ReqHeaders == nil {
		return ""
	}
	return e.ReqHeaders["User-Agent"]
}

// ARPRecord captures the sender IP->MAC binding advertised by an ARP packet.
type ARPRecord struct {
	Time      time.Time
	Operation uint16
	SenderIP  net.IP
	SenderMAC net.HardwareAddr
}
