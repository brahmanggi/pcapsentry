package source

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"pcapsentry/internal/traffic"
)

// jsonlSource parses a stream of JSON exchange objects — the minimal schema any
// LLM gateway or TLS-terminating proxy can emit. Objects may be one-per-line
// (JSONL) or whitespace-separated; a json.Decoder reads them either way.
//
// Minimal schema (all fields optional except host/method):
//
//	{"ts":"2026-12-09T10:00:00Z","client":"10.0.0.9","server":"203.0.113.10",
//	 "host":"api.openai.com","method":"POST","path":"/v1/chat/completions",
//	 "status":200,"req_headers":{"Authorization":"..."},
//	 "req_body":"...","resp_body":"..."}
type jsonlSource struct{ path string }

type jsonlRecord struct {
	TS          string            `json:"ts"`
	Client      string            `json:"client"`
	Server      string            `json:"server"`
	Port        uint16            `json:"port"`
	Host        string            `json:"host"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Status      int               `json:"status"`
	ReqHeaders  map[string]string `json:"req_headers"`
	RespHeaders map[string]string `json:"resp_headers"`
	ReqBody     string            `json:"req_body"`
	RespBody    string            `json:"resp_body"`
}

func (s *jsonlSource) Load() (*traffic.Model, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	m := &traffic.Model{Path: s.path, Source: "proxy-jsonl", Decrypted: true}
	dec := json.NewDecoder(f)
	line := 0
	for {
		line++
		var r jsonlRecord
		if err := dec.Decode(&r); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("parsing %s (record %d): %w", s.path, line, err)
		}
		ex := traffic.HTTPExchange{
			Host: r.Host, Method: r.Method, Path: r.Path, Status: r.Status,
			ServerPort: r.Port, ReqHeaders: r.ReqHeaders, RespHeaders: r.RespHeaders,
			ReqBody: clip(r.ReqBody), RespBody: clip(r.RespBody), Decrypted: true,
		}
		ex.Client = net.ParseIP(r.Client)
		ex.Server = net.ParseIP(r.Server)
		if r.TS != "" {
			if t, err := time.Parse(time.RFC3339, r.TS); err == nil {
				ex.Time = t
				m.Observe(t)
			}
		}
		m.Exchanges = append(m.Exchanges, ex)
	}
	return m, nil
}
