# pcapsentry

A small, dependency-light CLI that analyzes network traffic for signs of
**AI-service abuse** and other **cyberattacks**, then prints a report to the
terminal or as JSON.

It reads two kinds of input:

- **pcap / pcapng captures** — parsed in **pure Go** (no `libpcap` / CGO) via
  [`gopacket`](https://github.com/gopacket/gopacket).
- **decrypted HTTP logs** from a TLS-terminating proxy or LLM gateway, as
  **HAR** or **JSONL**. Because TLS hides prompt content on the wire, this is how
  the prompt-injection and data-to-AI detectors actually see what was sent.

```
$ pcapsentry capture.pcap

pcapsentry  capture.pcap (pcap)
570 packets · 294 flows · 1 HTTP · 330.8s
sha256 e1fb9ff759f00d0381264d2d561252ad01529965254698fe3faf9305a463ddd7
window 2026-12-09 10:00:00 → 2026-12-09 10:05:30 UTC · pcapsentry 0.4.0

Findings: CRITICAL 1  HIGH 8  MEDIUM 2  LOW 2

[CRITICAL] SYN flood / TCP DoS  (classic)
    src -  →  dst 10.0.0.1:80
    ATT&CK T1498 Network Denial of Service
    seen 10:00:00 → 10:00:00 UTC
    10.0.0.1:80 received 160 SYNs but only 0 SYN-ACKs across 50 source(s) …
    filter tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==10.0.0.1 && tcp.dstport==80
```

## What it detects

| Category | Detections |
|----------|------------|
| **Classic network attacks** | Port scans (vertical/horizontal), SYN floods / TCP DoS, credential brute force against auth services, ARP spoofing / cache poisoning, DNS tunneling, data exfiltration (large internal→external uploads) |
| **AI / LLM traffic & abuse** | Traffic to known AI providers (OpenAI, Anthropic, Gemini, Bedrock, Mistral, Groq, and more) via TLS SNI / DNS / HTTP; estimated data volume sent to AI services; high-volume automated/agent traffic; prompt-injection & jailbreak payloads in request bodies |
| **AI data loss & response abuse** (decrypted sources) | Secrets/PII sent **to** an AI service (AWS/GCP/GitHub/Slack/OpenAI keys, private keys, JWTs, SSNs, Luhn-valid cards, emails); jailbreak that **succeeded** (injection + non-refusal response); system-prompt leakage in responses; secrets/PII **returned** by the model |
| **Malware / C2 indicators** | C2 beaconing (regular, low-jitter callbacks); DGA-like high-entropy domains; frequently-abused TLDs |
| **Anomaly / heuristics** | Traffic-volume outliers (z-score), high connection fan-out, rarely-used high ports |
| **Threat-intel matching** (opt-in) | Observed domains, SNIs, HTTP hosts, and IPs (incl. DNS answers) matched against a local known-bad feed of domains/IPs/CIDRs via `--intel` — offline, air-gap-friendly |

> Detection is heuristic and evidence-based: every finding lists the concrete
> observations behind it so you can judge it. It flags things worth a look, not
> proven attacks.

## Built for DFIR workflows

The tool is read-only and deterministic, and every report is built to drop
straight into an incident record:

- **Evidence integrity** — each report stamps the input's **SHA-256**, the tool
  version, and the capture's UTC time window.
- **MITRE ATT&CK / ATLAS** — findings carry a technique ID (e.g. `T1046`,
  `T1498`, `T1110`; `AML.T0051` for LLM prompt injection) for IR reporting.
- **Timeline** — every finding has first-seen / last-seen timestamps.
- **Pivot back to the packets** — findings include a ready-to-paste **Wireshark
  display filter** so an analyst can jump straight to the evidence.
- **IOC export** — `--iocs` emits a deduplicated CSV of indicators (IPs,
  domains) with severity, technique, and sighting times, ready for a blocklist,
  SIEM watchlist, or threat-intel platform.

```
$ pcapsentry --iocs - capture.pcap
type,value,severity,detector,attack_technique,first_seen,last_seen
ip,10.0.0.1,CRITICAL,classic,T1498 Network Denial of Service,2026-12-09T10:00:00Z,...
ip,198.51.100.77,HIGH,c2,T1071.001 Application Layer Protocol: Web Protocols,...
```

## Install / build

Requires Go 1.25+.

```bash
go build -o pcapsentry ./cmd/pcapsentry
```

Dependencies are **vendored** (`vendor/`), so the build needs no network — it
works on an air-gapped box out of the box (Go auto-uses vendor mode). To prove
it:

```bash
GOPROXY=off go build -o pcapsentry ./cmd/pcapsentry
```

Or run without installing:

```bash
go run ./cmd/pcapsentry capture.pcap
```

## Usage

```
pcapsentry [flags] <capture.pcap | log.har | log.jsonl>

  --json                 output findings as JSON
  --format string        input format: auto|pcap|har|jsonl  (default "auto")
  --min-severity string  minimum severity to report:
                         info|low|medium|high|critical  (default "info")
  --redact               mask secrets/PII in request/response body snippets
  --intel string         match observed domains/IPs against local known-bad
                         feed file(s) (comma-separated paths)
  --iocs string          also write extracted IOCs as CSV to this path
                         (- for stdout, IOCs only)
  --no-color             disable ANSI colors in terminal output
  -o, --out string       write output to a file instead of stdout
```

Examples:

```bash
# Packet capture (format auto-detected)
pcapsentry traffic.pcapng

# Decrypted proxy / LLM-gateway log — enables prompt-injection detection
pcapsentry proxy.jsonl

# Only high-severity and above
pcapsentry --min-severity high traffic.pcapng

# Machine-readable, into a file (feed to a SIEM, jq, etc.)
pcapsentry --json -o findings.json traffic.pcapng
```

## Input formats

Format is auto-detected from the file (magic numbers for pcap/pcapng, a `"log"`
envelope for HAR, JSON objects otherwise); override with `--format`.

- **pcap / pcapng** — full flow + packet metadata; powers every detector.
- **HAR 1.2** — exported by browsers, mitmproxy, Charles, Burp. Decrypted
  request/response bodies.
- **JSONL** — the minimal schema any proxy/gateway can emit, one JSON object per
  line (a `json.Decoder` also accepts whitespace-separated or pretty-printed
  objects). All fields except `host`/`method` are optional:

  ```json
  {"ts":"2026-12-09T10:00:00Z","client":"10.0.0.9","server":"203.0.113.10",
   "host":"api.openai.com","method":"POST","path":"/v1/chat/completions",
   "status":200,"req_headers":{"Authorization":"..."},
   "req_body":"...","resp_body":"..."}
  ```

Log sources leave `Flows`/DNS/ARP empty, so the pcap-only detectors (SYN flood,
ARP spoof, etc.) simply produce nothing for them — the content and AI-traffic
detectors do the work instead.

## Handling TLS / encrypted traffic

Most real traffic to AI services is TLS-encrypted, so a plain `.pcap` gives you
two very different levels of visibility depending on the detector. You do **not**
always need a proxy — it depends on what you want to catch.

**Works on raw TLS pcap, no decryption needed** — these read only metadata that
stays in the clear on the wire:

| Detector | What it reads from encrypted traffic |
|----------|--------------------------------------|
| `classic` | IPs, ports, TCP flags, DNS queries, ARP — port scans, SYN floods, brute force, DNS tunneling, exfil-by-volume |
| `c2` | Connection timing & regularity (beaconing), SNI/DNS domains (DGA, abused TLDs) |
| `anomaly` | Flow volume, connection fan-out, rare high ports |
| `intel` | Destination IPs, DNS answers, and TLS **SNI** matched against your `--intel` feed |
| `ai` (destinations) | AI provider endpoints via TLS **SNI** / DNS — detects *that* a host talked to OpenAI/Anthropic/etc., but not what was said |

The TLS **SNI** (server name) in the ClientHello is sent in cleartext, which is
why destination-level AI detection and domain intel still work on raw pcap.
(Encrypted ClientHello / ECH would hide the SNI too; then only IP/DNS remain.)

**Needs a decrypted source** — these inspect the HTTP request/response *body*,
which TLS hides completely:

| Detector | What it needs the body for |
|----------|----------------------------|
| `ai` (content) | Prompt-injection / jailbreak payloads in request bodies |
| `dlp` | Secrets/PII sent **to** an AI service |
| `response` | Jailbreak success, system-prompt leakage, secrets/PII **returned** by the model |

To feed these detectors, give pcapsentry data that is already decrypted, as
**HAR** or **JSONL**:

1. **TLS-terminating proxy / LLM gateway** (recommended for DFIR) — point
   clients at mitmproxy, Burp, Charles, Envoy, LiteLLM, or your internal LLM
   gateway, and export the exchanges as HAR or JSONL. The proxy, not pcapsentry,
   does the decryption; pcapsentry just reads the logs. This is auditable and
   does not require touching the original `.pcap`.

   ```bash
   pcapsentry proxy.jsonl        # or proxy.har
   ```

2. **SSLKEYLOGFILE** (when you captured at an endpoint you control) — if the TLS
   session keys were logged at capture time (set `SSLKEYLOGFILE` before launching
   the client), decrypt the pcap in Wireshark/`tshark` and export the HTTP
   objects to HAR, then run pcapsentry on that HAR.

pcapsentry itself never decrypts TLS and holds no private keys — by design, so
it stays a read-only, deterministic analysis step. Decryption happens upstream
(proxy or capture host), and the decrypted logs are treated as sensitive input
(see [Limitations](#limitations)).

## Try it on the bundled samples

Synthetic fixtures are committed in `testdata/`:

```bash
# pcap that triggers every packet-level detector (regenerate: go run ./cmd/gen-sample)
go run ./cmd/pcapsentry testdata/sample.pcap

# decrypted proxy log: prompt injection + shadow-AI usage
go run ./cmd/pcapsentry testdata/sample-proxy.jsonl

# decrypted log with secrets/PII and a successful jailbreak (try --redact)
go run ./cmd/pcapsentry --redact testdata/sample-dlp.jsonl

# match traffic against a local known-bad threat-intel feed (offline)
go run ./cmd/pcapsentry --intel testdata/intel-feed.txt testdata/sample-dlp.jsonl
```

### Threat-intel feed format

`--intel` takes one or more plain-text files (comma-separated). One indicator
per line; `#` or `;` begins a comment, and the first comma/whitespace field is
used (so `domain,category,date` feed exports work). Each line is classified
automatically:

- **domain** — matches the host or any subdomain (`evil.com` matches `api.evil.com`)
- **IP** — exact match
- **CIDR** — range match (`198.51.100.0/24`)

URLs are reduced to their host and a leading `*.` wildcard to its apex. See
[`testdata/intel-feed.txt`](testdata/intel-feed.txt) for an example.

## How it works

The code is organized as a few **deep modules** — a lot of behaviour behind a
small interface — with two seams: the **input** (`Source`) and the **analysis**
(`Detector`).

- **`internal/traffic`** — the source-agnostic read-model (`Model`): packets,
  bidirectional **flows**, DNS, TLS **SNI**, and HTTP **exchanges** (request +
  response). Detectors read this and never see raw bytes.
- **`internal/source`** — the input seam. `Load(path, format)` dispatches to one
  of three adapters that all produce a `*traffic.Model`: `pcap` (gopacket + the
  hand-rolled TLS/HTTP parsers), `har`, and `jsonl`.
- **`internal/detect`** — the analysis seam. One `Detector` interface
  (`Detect(*traffic.Model) []Finding`) with seven adapters: `classic`, `ai`,
  `dlp`, `response`, `intel`, `c2`, `anomaly`. A shared `sensitive` scanner powers
  the DLP/response detectors and `--redact`. Thresholds are centralized in
  `Config`. Add a technique by implementing `Detector` and registering it in `All`.
- **`internal/intel`** — the optional known-bad feed loader and matcher behind
  `--intel`; a small, offline, dependency-free module (domain suffix + IP/CIDR).
- **`internal/report`** — `Terminal` and `JSON` render the same findings two
  ways.
- **`cmd/pcapsentry`** — wires it together: load → run detectors → filter → render.

## Limitations

- TLS payloads are encrypted, so prompt/content inspection needs a **decrypted
  log source** (HAR/JSONL from a TLS-terminating proxy); from pcap it only sees
  cleartext HTTP. AI *destinations* are still detected via SNI/DNS over HTTPS.
- Decrypted logs contain secrets and PII — treat them as sensitive, keep them out
  of version control, and don't share raw captures. Reports never print raw
  secrets (DLP evidence is always masked); pass `--redact` to also scrub
  secrets/PII from request/response body snippets.
- Heuristics use fixed thresholds (tunable in `detect.Config`); very small or
  very unusual captures may need adjustment.
- Heuristic "suspicious domain" detection is based on entropy and TLD rules, not
  reputation. For known-bad matching, supply your own local feed with `--intel`;
  there is no bundled or online reputation database (by design — it stays offline).
- Flow direction is inferred from the first packet seen, so mid-stream captures
  can misattribute the initiator.

## Development

```bash
go test ./...   # unit tests for parsers, helpers, and the detector seam
go vet ./...
```
