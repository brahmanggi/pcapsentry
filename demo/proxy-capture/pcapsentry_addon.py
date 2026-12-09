"""
pcapsentry mitmproxy addon — capture decrypted HTTP(S) exchanges as pcapsentry JSONL.

mitmproxy is a TLS-terminating proxy: it decrypts HTTPS using its own CA, so it
sees request/response bodies that are otherwise invisible on the wire. This addon
writes one JSON object per exchange, in the schema pcapsentry's JSONL loader
expects (see internal/source/jsonl.go), so the body-content detectors
(ai content, dlp, response) have something to read.

pcapsentry never decrypts TLS and holds no keys — mitmproxy does the decryption
here, and pcapsentry only reads the resulting log. That keeps pcapsentry a
read-only, deterministic analysis step.

Usage
-----
    # 1. install mitmproxy once (needs Python 3.10+):
    pip install mitmproxy

    # 2. run it with this addon; it writes ./capture.jsonl
    mitmdump -s pcapsentry_addon.py

    # (set the output path explicitly if you like)
    mitmdump -s pcapsentry_addon.py --set pcapsentry_out=/evidence/capture.jsonl

    # 3. point your clients at the proxy (default http://localhost:8080) and
    #    trust the mitmproxy CA so TLS is terminated. For a one-off client:
    export HTTPS_PROXY=http://localhost:8080
    curl --proxy http://localhost:8080 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem \
         https://api.openai.com/v1/chat/completions -d @request.json

    # 4. analyze the decrypted log:
    pcapsentry capture.jsonl

Only capture what you are authorized to intercept. The decrypted log is
sensitive evidence — store and transmit it accordingly.
"""

import json
from mitmproxy import ctx, http

# Bodies are clipped so the evidence log stays a reasonable size; pcapsentry
# only needs enough body to match on. Raise if you want fuller captures.
MAX_BODY = 64 * 1024


def load(loader):
    loader.add_option(
        name="pcapsentry_out",
        typespec=str,
        default="capture.jsonl",
        help="Path to write pcapsentry JSONL exchanges to.",
    )


def _body(message) -> str:
    if message is None:
        return ""
    try:
        text = message.get_text(strict=False)
    except Exception:
        text = None
    if text is None:
        # Binary / undecodable body: record its size rather than raw bytes.
        return f"<{len(message.raw_content or b'')} bytes>"
    return text[:MAX_BODY]


def response(flow: http.HTTPFlow) -> None:
    req = flow.request
    resp = flow.response

    # client_conn.peername is (ip, port); server_conn.peername may be None for
    # replayed or intercepted flows.
    client_ip = flow.client_conn.peername[0] if flow.client_conn.peername else ""
    server_ip = ""
    if flow.server_conn and flow.server_conn.peername:
        server_ip = flow.server_conn.peername[0]

    record = {
        "ts": flow.request.timestamp_start and _rfc3339(flow.request.timestamp_start),
        "client": client_ip,
        "server": server_ip,
        "port": req.port,
        "host": req.pretty_host,
        "method": req.method,
        "path": req.path,
        "status": resp.status_code if resp else 0,
        "req_headers": dict(req.headers),
        "resp_headers": dict(resp.headers) if resp else {},
        "req_body": _body(req),
        "resp_body": _body(resp),
    }

    out = ctx.options.pcapsentry_out
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _rfc3339(epoch: float) -> str:
    import datetime

    return (
        datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )
