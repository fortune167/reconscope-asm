"""FastAPI routes and in-memory latest-report store."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates

from app.models import Asset, DNSRecords, HeaderFinding, ReconReport, ScanRequest, TLSMetadata
from app.recon import run_scan

app = FastAPI(
    title="ReconScope ASM",
    version="1.0.0",
    description="Authorized attack surface inventory and security header auditing.",
)
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
latest_report: ReconReport | None = None


def demo_report() -> ReconReport:
    assets = [
        Asset(
            hostname="scanme.nmap.org",
            source=["root"],
            dns=DNSRecords(a=["45.33.32.156"]),
            live=True,
            url="https://scanme.nmap.org",
            status_code=200,
            server="Apache",
            title="Scanme!",
            latency_ms=48.2,
            tls=TLSMetadata(
                available=True,
                issuer="Let's Encrypt",
                subject_cn="scanme.nmap.org",
                expires_at=datetime.now(timezone.utc) + timedelta(days=72),
                days_remaining=72,
            ),
            headers=[
                HeaderFinding(name="strict-transport-security", present=True, value="max-age=31536000"),
                HeaderFinding(name="content-security-policy", present=False),
                HeaderFinding(name="x-frame-options", present=True, value="SAMEORIGIN"),
                HeaderFinding(name="x-content-type-options", present=True, value="nosniff"),
            ],
            risk="Medium",
            risk_reasons=["Missing security headers: content-security-policy"],
        ),
        Asset(
            hostname="api.scanme.nmap.org",
            source=["crt.sh", "wordlist"],
            dns=DNSRecords(),
            risk="Medium",
            risk_reasons=["No public IP address resolved; network probing skipped"],
        ),
        Asset(
            hostname="docs.scanme.nmap.org",
            source=["wordlist"],
            dns=DNSRecords(a=["45.33.32.156"]),
            live=True,
            url="https://docs.scanme.nmap.org",
            status_code=403,
            server="nginx",
            latency_ms=81.6,
            tls=TLSMetadata(error="SSLCertVerificationError"),
            headers=[
                HeaderFinding(name="strict-transport-security", present=False),
                HeaderFinding(name="content-security-policy", present=False),
                HeaderFinding(name="x-frame-options", present=True, value="DENY"),
                HeaderFinding(name="x-content-type-options", present=True, value="nosniff"),
            ],
            risk="High",
            risk_reasons=[
                "Missing security headers: strict-transport-security, content-security-policy",
                "TLS certificate could not be inspected",
            ],
        ),
    ]
    return ReconReport(
        domain="scanme.nmap.org",
        mode="demo",
        scanned_at=datetime.now(timezone.utc),
        duration_seconds=1.24,
        assets=assets,
    )


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "index.html", {"report": latest_report})


@app.post("/api/scan", response_model=ReconReport)
async def scan(payload: ScanRequest) -> ReconReport:
    global latest_report
    try:
        latest_report = await run_scan(payload.domain, payload.mode)
        return latest_report
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/demo", response_model=ReconReport)
async def load_demo() -> ReconReport:
    global latest_report
    latest_report = demo_report()
    return latest_report


@app.get("/api/report/export")
async def export_report(format: Literal["json", "markdown"] = Query("json")) -> Response:
    if latest_report is None:
        raise HTTPException(status_code=404, detail="No scan report is available. Run a scan or load the demo first.")
    if format == "json":
        body = latest_report.model_dump_json(indent=2)
        media_type, filename = "application/json", "reconscope-report.json"
    else:
        def cell(value: str | None) -> str:
            return (value or "—").replace("|", "\\|").replace("\r", " ").replace("\n", " ")

        rows = [
            f"# ReconScope ASM Report: {latest_report.domain}",
            "",
            f"- Mode: {latest_report.mode}",
            f"- Scanned: {latest_report.scanned_at.isoformat()}",
            f"- Duration: {latest_report.duration_seconds:.2f} seconds",
            f"- Assets: {len(latest_report.assets)}",
            f"- Live web services: {sum(asset.live for asset in latest_report.assets)}",
            f"- TLS warnings: {sum(bool(asset.tls.error or asset.tls.expired or asset.tls.expiring_soon) for asset in latest_report.assets)}",
            f"- High-risk assets: {sum(asset.risk == 'High' for asset in latest_report.assets)}",
            "",
            "| Host | Source | Live | HTTP | Risk | DNS |",
            "|---|---|---:|---:|---|---|",
        ]
        for asset in latest_report.assets:
            dns_text = cell(", ".join(asset.dns.a + asset.dns.aaaa))
            rows.append(
                f"| {asset.hostname} | {', '.join(asset.source) or '—'} | {'Yes' if asset.live else 'No'} | "
                f"{asset.status_code if asset.status_code is not None else '—'} | {asset.risk} | {dns_text} |"
            )
            if asset.risk_reasons:
                rows.append(f"  - Findings: {cell('; '.join(asset.risk_reasons))}")
            if asset.live:
                rows.append(
                    f"  - Web: {cell(asset.url)} · {cell(asset.title or asset.server)} · "
                    f"{asset.latency_ms if asset.latency_ms is not None else '—'} ms · redirect {cell(asset.redirect_url)}"
                )
            if asset.tls.available or asset.tls.error:
                tls_state = asset.tls.error or f"{asset.tls.days_remaining} days remaining"
                rows.append(
                    f"  - TLS: {cell(asset.tls.subject_cn)} · issuer {cell(asset.tls.issuer)} · "
                    f"expires {cell(asset.tls.expires_at.isoformat() if asset.tls.expires_at else None)} · {cell(tls_state)}"
                )
            if asset.headers:
                header_state = ", ".join(
                    f"{finding.name}: {finding.value if finding.present and finding.value else 'present' if finding.present else 'missing'}"
                    for finding in asset.headers
                )
                rows.append(f"  - Headers: {cell(header_state)}")
        if latest_report.errors:
            rows.extend(["", "## Scan errors", ""])
            rows.extend(f"- {cell(error)}" for error in latest_report.errors)
        body = "\n".join(rows)
        media_type, filename = "text/markdown; charset=utf-8", "reconscope-report.md"
    return Response(body, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"'})
