# pcapsentry

A small, dependency-light CLI that analyzes a `.pcap` / `.pcapng` capture for
signs of **AI-service abuse** and other **cyberattacks**, then prints a report
to the terminal or as JSON.

It reads capture files in **pure Go** (no `libpcap` / CGO required) using
[`gopacket`](https://github.com/gopacket/gopacket), so it builds into a single
static binary.

```
$ pcapsentry capture.pcap

pcapsentry  capture.pcap
570 packets · 294 flows · 330.8s capture

Findings: CRITICAL 1  HIGH 8  MEDIUM 2  LOW 2

[CRITICAL] SYN flood / TCP DoS  (classic/classic)
    src -  →  dst 10.0.0.1:80
    10.0.0.1:80 received 160 SYNs but only 0 SYN-ACKs across 50 source(s) …
```

## What it detects

| Category | Detections |
|----------|------------|
| **Classic network attacks** | Port scans (vertical/horizontal), SYN floods / TCP DoS, credential brute force against auth services, ARP spoofing / cache poisoning, DNS tunneling, data exfiltration (large internal→external uploads) |
| **AI / LLM traffic & abuse** | Traffic to known AI providers (OpenAI, Anthropic, Gemini, Bedrock, Mistral, Groq, and more) via TLS SNI / DNS / HTTP; estimated data volume sent to AI services (possible data leakage); high-volume automated/agent traffic; prompt-injection & jailbreak payloads in cleartext requests |
| **Malware / C2 indicators** | C2 beaconing (regular, low-jitter callbacks); DGA-like high-entropy domains; frequently-abused TLDs |
| **Anomaly / heuristics** | Traffic-volume outliers (z-score), high connection fan-out, rarely-used high ports |

> Detection is heuristic and evidence-based: every finding lists the concrete
> observations behind it so you can judge it. It flags things worth a look, not
> proven attacks.

## Install / build

Requires Go 1.25+.

```bash
go build -o pcapsentry ./cmd/pcapsentry
```

Or run without installing:

```bash
go run ./cmd/pcapsentry capture.pcap
```

## Usage

```
pcapsentry [flags] <capture.pcap>

  --json                 output findings as JSON
  --min-severity string  minimum severity to report:
                         info|low|medium|high|critical  (default "info")
  --no-color             disable ANSI colors in terminal output
  -o, --out string       write output to a file instead of stdout
```

Examples:

```bash
# Human-readable report
pcapsentry traffic.pcapng

# Only high-severity and above
pcapsentry --min-severity high traffic.pcapng

# Machine-readable, into a file (feed to a SIEM, jq, etc.)
pcapsentry --json -o findings.json traffic.pcapng
```

## Try it on the bundled sample

A synthetic capture that triggers every detector is committed at
`testdata/sample.pcap` (regenerate it with `go run ./cmd/gen-sample`):

```bash
go run ./cmd/pcapsentry testdata/sample.pcap
```

## How it works

The code is organized as a few **deep modules** — a lot of behaviour behind a
small interface:

- **`internal/capture`** — `Load(path)` parses the whole file once into a
  read-only model: packets, bidirectional **flows**, DNS queries, TLS **SNI**,
  and cleartext **HTTP**. All link/network/transport decoding and the hand-rolled
  TLS ClientHello / HTTP parsers live here; nothing downstream touches raw bytes.
- **`internal/detect`** — the analysis seam. One `Detector` interface
  (`Detect(*Capture) []Finding`) with four adapters: `classic`, `ai`, `c2`,
  `anomaly`. Thresholds are centralized in `Config`. Add a technique by
  implementing `Detector` and registering it in `All`.
- **`internal/report`** — `Terminal` and `JSON` render the same findings two
  ways.
- **`cmd/pcapsentry`** — wires it together: load → run detectors → filter → render.

## Limitations

- TLS payloads are encrypted, so AI/prompt-injection content inspection only
  sees **cleartext HTTP**. AI *destinations* are still detected via SNI/DNS even
  over HTTPS.
- Heuristics use fixed thresholds (tunable in `detect.Config`); very small or
  very unusual captures may need adjustment.
- There is no external threat-intelligence feed; "suspicious domain" is based on
  entropy and TLD heuristics, not a reputation database.
- Flow direction is inferred from the first packet seen, so mid-stream captures
  can misattribute the initiator.

## Development

```bash
go test ./...   # unit tests for parsers, helpers, and the detector seam
go vet ./...
```
