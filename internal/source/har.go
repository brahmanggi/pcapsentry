package source

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"pcapsentry/internal/traffic"
)

// harSource parses a HAR 1.2 archive (exported by browsers, mitmproxy, Charles,
// Burp, etc.) into decrypted HTTP exchanges.
type harSource struct{ path string }

type harFile struct {
	Log struct {
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harEntry struct {
	Started         string `json:"startedDateTime"`
	ServerIPAddress string `json:"serverIPAddress"`
	Request         struct {
		Method   string       `json:"method"`
		URL      string       `json:"url"`
		Headers  []harNV      `json:"headers"`
		PostData *harPostData `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int     `json:"status"`
		Headers []harNV `json:"headers"`
		Content struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"response"`
}

type harNV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type harPostData struct {
	Text string `json:"text"`
}

func (s *harSource) Load() (*traffic.Model, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var h harFile
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("parsing HAR %s: %w", s.path, err)
	}
	m := &traffic.Model{Path: s.path, Source: "har", Decrypted: true}
	for _, e := range h.Log.Entries {
		ex := traffic.HTTPExchange{
			Method:      e.Request.Method,
			Status:      e.Response.Status,
			ReqHeaders:  nvMap(e.Request.Headers),
			RespHeaders: nvMap(e.Response.Headers),
			RespBody:    clip(e.Response.Content.Text),
			Decrypted:   true,
		}
		if e.Request.PostData != nil {
			ex.ReqBody = clip(e.Request.PostData.Text)
		}
		if u, err := url.Parse(e.Request.URL); err == nil {
			ex.Host = u.Host
			ex.Path = u.RequestURI()
			ex.ServerPort = portFor(u)
		}
		if ip := net.ParseIP(e.ServerIPAddress); ip != nil {
			ex.Server = ip
		}
		if t, err := time.Parse(time.RFC3339, e.Started); err == nil {
			ex.Time = t
			m.Observe(t)
		}
		m.Exchanges = append(m.Exchanges, ex)
	}
	return m, nil
}

func nvMap(nv []harNV) map[string]string {
	if len(nv) == 0 {
		return nil
	}
	out := make(map[string]string, len(nv))
	for _, p := range nv {
		out[canonHeader(p.Name)] = p.Value
	}
	return out
}

func portFor(u *url.URL) uint16 {
	if p := u.Port(); p != "" {
		var n int
		fmt.Sscanf(p, "%d", &n)
		return uint16(n)
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

// clip caps very large bodies so one giant response can't blow up memory or the
// report; detectors only need enough to match on.
func clip(s string) string {
	const max = 1 << 16 // 64 KiB
	if len(s) > max {
		return s[:max]
	}
	return s
}
