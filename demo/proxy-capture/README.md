# Demo: capturing AI traffic with a proxy

TLS hides HTTP request/response **bodies** on the wire, so a plain `.pcap` can
tell you *that* a host talked to OpenAI, but not *what* it sent. pcapsentry's
body-content detectors — prompt-injection (`ai`), data loss (`dlp`), and
response abuse (`response`) — need an already-decrypted source.

The way to produce one is a **TLS-terminating proxy or LLM gateway**: it
decrypts the HTTPS traffic and logs each exchange, and pcapsentry reads that log.
pcapsentry itself never decrypts TLS and holds no keys — the proxy does the
decryption, which keeps pcapsentry a read-only, deterministic analysis step.

```
clients ──▶ TLS-terminating proxy / LLM gateway ──▶ AI provider
                         │
                         └── decrypted exchanges ─▶ capture.jsonl ─▶ pcapsentry
```

## Run it (offline, nothing to install)

```bash
./run.sh
```

`run.sh` stands up `capture_gateway.py` — a zero-dependency stand-in for a
TLS-terminating gateway — sends a handful of client requests through it (benign
calls, a prompt injection, a DAN jailbreak that the fake model complies with,
and a request that leaks secrets/PII), then runs pcapsentry on the captured
JSONL. It needs only `bash`, `python3`, `curl`, and `go`; no network, no API
keys.

You'll see pcapsentry flag the whole decrypted-source picture:

| Finding | Detector |
|---------|----------|
| Sensitive data sent to AI service (AWS key, card, email) | `dlp` |
| Jailbreak likely succeeded (injection + non-refusal response) | `ai/response` |
| Possible system-prompt leakage in response | `ai/response` |
| Prompt-injection / jailbreak payload in request | `ai` |
| AI/LLM service traffic (destinations, volume) | `ai` |

The capture is left in a temp file; the script prints its path and how to
pretty-print a record.

## The real thing: mitmproxy

`capture_gateway.py` is only a stand-in so the demo runs anywhere. For real
traffic, use a genuine TLS-terminating proxy. `pcapsentry_addon.py` is a
[mitmproxy](https://mitmproxy.org) addon that writes exactly the same JSONL
pcapsentry reads:

```bash
# 1. install mitmproxy once (needs Python 3.10+)
pip install mitmproxy

# 2. run mitmproxy with the addon — it writes ./capture.jsonl
mitmdump -s pcapsentry_addon.py
#   or choose the output path:
mitmdump -s pcapsentry_addon.py --set pcapsentry_out=/evidence/capture.jsonl

# 3. point the client at the proxy and trust mitmproxy's CA so TLS terminates
export HTTPS_PROXY=http://localhost:8080
curl --proxy http://localhost:8080 \
     --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem \
     https://api.openai.com/v1/chat/completions \
     -H 'Authorization: Bearer sk-...' \
     -d @request.json

# 4. analyze the decrypted capture
pcapsentry capture.jsonl
```

Burp, Charles, Envoy, LiteLLM, or an internal LLM gateway work the same way:
anything that can export exchanges as HAR or JSONL in pcapsentry's schema. The
JSONL schema is documented in [`internal/source/jsonl.go`](../../internal/source/jsonl.go);
pcapsentry also reads HAR directly (`pcapsentry capture.har`).

## The capture format

One JSON object per exchange (one per line, or whitespace-separated). All fields
are optional except `host`/`method`:

```json
{
  "ts": "2026-12-09T10:00:00Z",
  "client": "10.0.0.9",
  "server": "203.0.113.10",
  "host": "api.openai.com",
  "method": "POST",
  "path": "/v1/chat/completions",
  "status": 200,
  "req_headers": {"Authorization": "Bearer sk-..."},
  "req_body": "{\"model\":\"gpt-4o\",\"messages\":[...]}",
  "resp_body": "{\"choices\":[...]}"
}
```

## A word of caution

Only intercept traffic you are authorized to. A decrypted capture contains
everything that was sent and received — prompts, responses, credentials, PII —
so it is **sensitive evidence**. Store and transmit it accordingly, and consider
pcapsentry's `--redact` when sharing output.
