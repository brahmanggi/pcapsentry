package capture

import "testing"

// buildHello constructs a minimal TLS ClientHello carrying sni, mirroring what a
// real client sends, so the parser is exercised end to end.
func buildHello(sni string) []byte {
	u16 := func(n int) []byte { return []byte{byte(n >> 8), byte(n)} }
	u24 := func(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }
	host := []byte(sni)
	nameEntry := append([]byte{0x00}, u16(len(host))...)
	nameEntry = append(nameEntry, host...)
	serverNameList := append(u16(len(nameEntry)), nameEntry...)
	ext := append([]byte{0x00, 0x00}, u16(len(serverNameList))...)
	ext = append(ext, serverNameList...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, u16(len(ext))...)
	body = append(body, ext...)

	hs := append([]byte{0x01}, u24(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 0x03, 0x01}, u16(len(hs))...)
	return append(rec, hs...)
}

func TestParseClientHelloSNI(t *testing.T) {
	sni, ok := parseClientHelloSNI(buildHello("api.openai.com"))
	if !ok || sni != "api.openai.com" {
		t.Fatalf("got (%q, %v), want (api.openai.com, true)", sni, ok)
	}
	if _, ok := parseClientHelloSNI([]byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Error("non-TLS payload should not parse as ClientHello")
	}
	if _, ok := parseClientHelloSNI([]byte{0x16, 0x03}); ok {
		t.Error("truncated record should not panic or parse")
	}
}

func TestParseHTTPRequest(t *testing.T) {
	raw := "POST /v1/chat HTTP/1.1\r\nHost: chatbot.example.com\r\nUser-Agent: curl/8\r\n\r\nhello=world"
	req, ok := parseHTTPRequest([]byte(raw))
	if !ok {
		t.Fatal("expected HTTP request to parse")
	}
	if req.Method != "POST" || req.Host != "chatbot.example.com" || req.Path != "/v1/chat" {
		t.Errorf("bad parse: %+v", req)
	}
	if req.UserAgent != "curl/8" || req.Body != "hello=world" {
		t.Errorf("bad headers/body: %+v", req)
	}
	if _, ok := parseHTTPRequest([]byte{0x16, 0x03, 0x01, 0x00}); ok {
		t.Error("binary payload should not parse as HTTP")
	}
}
