# ReconScope ASM

ReconScope ASM is a FastAPI dashboard for authorized external attack surface inventory. It gathers subdomains from public Certificate Transparency data, resolves DNS, probes public web services, inspects TLS certificates, and checks security response headers.

## Features

- Passive discovery from crt.sh and DNS checks for the root and discovered names.
- Optional active checks of a curated 12-name wordlist (`www`, `api`, `dev`, `staging`, `mail`, `vpn`, `admin`, `portal`, `cdn`, `status`, `blog`, `docs`).
- HTTP/S status, server banner, title, redirect, and response latency.
- TLS issuer, subject CN, expiration, days remaining, and warning states.
- HSTS, CSP, X-Frame-Options, and X-Content-Type-Options findings with a Low/Medium/High asset risk rating.
- JSON API and downloadable JSON or Markdown report.
- An offline demo view that does not contact external hosts.

## Architecture

```text
app/main.py             FastAPI routes, demo report, and latest-report export
app/models.py           Strict Pydantic v2 request and report schemas
app/recon.py            Async CT/DNS/HTTP orchestration, TLS, and risk scoring
templates/index.html    Tailwind CDN dashboard with plain browser JavaScript
tests/test_recon.py     Validation, parsing, audit, and endpoint tests
```

The scan route accepts a domain name rather than a URL or IP. Requests are constrained with an asyncio semaphore and short network timeouts. Hosts without public A/AAAA answers are not probed over HTTP/TLS. Certificate Transparency lookup is a third-party data request to crt.sh. The latest report is held in process memory, so it resets on restart and is not shared across multiple workers.

## Ethical use

Only scan domains that you own or have explicit authorization to assess. Passive mode makes a query to crt.sh and resolves discovered names. Active mode additionally checks the built-in wordlist and sends HTTP/TLS connections to discovered hosts with public DNS addresses. Do not assess systems outside your approved scope. Respect the target’s policies and applicable law.

## Setup

Python 3.10 or newer is required.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. Tailwind CSS loads via CDN. Loading the demo does not scan or contact any target hosts.

## API examples

Start a passive scan:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","mode":"passive"}'
```

Active wordlist scan:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","mode":"active"}'
```

Load the offline demonstration or export the latest report:

```bash
curl -X POST http://127.0.0.1:8000/api/demo
curl -OJ 'http://127.0.0.1:8000/api/report/export?format=json'
curl -OJ 'http://127.0.0.1:8000/api/report/export?format=markdown'
```

Routes are `GET /`, `POST /api/scan`, `POST /api/demo`, and `GET /api/report/export?format=json|markdown`. Invalid domains return HTTP 422; export before a report exists returns HTTP 404.

## Tests

```bash
python -m pytest
```

The suite uses mock DNS and HTTP transports and does not require target network access.
