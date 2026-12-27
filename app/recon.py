"""Async passive and active discovery with bounded public-host probing."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

import dns.asyncresolver
import dns.exception
import httpx

from app.models import Asset, DNSRecords, HeaderFinding, ReconReport, TLSMetadata, validate_domain

WORDLIST = ("www", "api", "dev", "staging", "mail", "vpn", "admin", "portal", "cdn", "status", "blog", "docs")
MAX_DISCOVERED_HOSTS = 500
MAX_PAGE_BYTES = 256_000
MAX_CT_BYTES = 5_000_000
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)


def parse_crtsh(payload: Any, domain: str) -> set[str]:
    """Extract valid in-scope DNS names from crt.sh JSON rows."""
    result: set[str] = set()
    if not isinstance(payload, list):
        return result
    suffix = f".{domain}"
    for row in payload:
        if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
            continue
        for candidate in row["name_value"].splitlines():
            candidate = candidate.strip().lower().removeprefix("*.").rstrip(".")
            if candidate == domain or candidate.endswith(suffix):
                try:
                    result.add(validate_domain(candidate))
                except ValueError:
                    continue
    return result


def is_public_address(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


async def resolve_dns(hostname: str, resolver: dns.asyncresolver.Resolver | None = None) -> DNSRecords:
    resolver = resolver or dns.asyncresolver.Resolver()

    async def query(record_type: str) -> list[str]:
        try:
            answer = await resolver.resolve(hostname, record_type, lifetime=2.5, raise_on_no_answer=False)
            return [str(item).rstrip(".") for item in answer] if answer.rrset else []
        except (dns.exception.DNSException, OSError, asyncio.TimeoutError):
            return []

    a, aaaa, cname = await asyncio.gather(query("A"), query("AAAA"), query("CNAME"))
    return DNSRecords(a=a, aaaa=aaaa, cname=cname)


def risk_for(headers: list[HeaderFinding], tls: TLSMetadata, live: bool) -> tuple[str, list[str]]:
    if not live:
        return "Medium", ["No public web service responded"]
    missing = [item.name for item in headers if not item.present]
    reasons: list[str] = []
    if missing:
        reasons.append("Missing security headers: " + ", ".join(missing))
    if tls.expired:
        reasons.append("TLS certificate is expired")
    elif tls.expiring_soon:
        reasons.append("TLS certificate expires within 30 days")
    if tls.error:
        reasons.append("TLS certificate could not be inspected")
    score = len(missing) + (2 if tls.expired else 1 if tls.expiring_soon or tls.error else 0)
    risk = "High" if score >= 3 else "Medium" if score else "Low"
    return risk, reasons or ["Expected security headers are present and TLS is healthy"]


async def inspect_tls(hostname: str, timeout: float = 3.0) -> TLSMetadata:
    """Inspect a certificate in a worker thread to avoid blocking the event loop."""

    def blocking_inspect() -> TLSMetadata:
        context = ssl.create_default_context()
        with (
            socket.create_connection((hostname, 443), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=hostname) as secured,
        ):
            cert = secured.getpeercert()
        cn = next((v for group in cert.get("subject", ()) for k, v in group if k == "commonName"), None)
        issuer = ", ".join(f"{k}={v}" for group in cert.get("issuer", ()) for k, v in group)
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        return TLSMetadata(
            available=True,
            issuer=issuer or None,
            subject_cn=cn,
            expires_at=expires,
            days_remaining=days,
            expired=days < 0,
            expiring_soon=0 <= days <= 30,
        )

    try:
        return await asyncio.wait_for(asyncio.to_thread(blocking_inspect), timeout=timeout + 0.5)
    except (OSError, ssl.SSLError, ValueError, KeyError, asyncio.TimeoutError) as exc:
        return TLSMetadata(error=type(exc).__name__)


async def probe_http(hostname: str, client: httpx.AsyncClient) -> dict[str, Any]:
    last_error: Exception | None = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        started = time.perf_counter()
        try:
            # Stream the response and stop after a small prefix. A misconfigured or
            # hostile endpoint must not make a scan buffer an unbounded response.
            async with client.stream("GET", url, follow_redirects=False) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    remaining = MAX_PAGE_BYTES - len(body)
                    if remaining <= 0:
                        break
                    body.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        break
            latency = (time.perf_counter() - started) * 1000
            page = bytes(body).decode(response.encoding or "utf-8", errors="replace")
            match = TITLE_RE.search(page[:100_000])
            headers = [
                HeaderFinding(name=name, present=name in response.headers, value=response.headers.get(name))
                for name in SECURITY_HEADERS
            ]
            return {
                "live": True,
                "url": url,
                "status_code": response.status_code,
                "server": response.headers.get("server"),
                "title": re.sub(r"\s+", " ", match.group(1)).strip()[:300] if match else None,
                "redirect_url": str(response.next_request.url)
                if response.next_request
                else response.headers.get("location"),
                "latency_ms": round(latency, 2),
                "headers": headers,
            }
        except (httpx.HTTPError, OSError) as exc:
            last_error = exc
    return {"live": False, "headers": [], "error": type(last_error).__name__ if last_error else "No response"}


async def run_scan(domain: str, mode: str = "passive", concurrency: int = 12) -> ReconReport:
    domain = validate_domain(domain)
    if mode not in {"passive", "active"}:
        raise ValueError("Unsupported scan mode")
    concurrency = max(1, min(concurrency, 64))
    started = time.perf_counter()
    errors: list[str] = []
    found: dict[str, set[str]] = {domain: {"root"}}
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(4.0),
        limits=limits,
        headers={"User-Agent": "ReconScopeASM/1.0 (authorized security inventory)"},
        trust_env=False,
    ) as client:
        try:
            async with client.stream(
                "GET", "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}
            ) as response:
                response.raise_for_status()
                payload = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(payload) + len(chunk) > MAX_CT_BYTES:
                        raise ValueError("Certificate Transparency response exceeded the size limit")
                    payload.extend(chunk)
            for host in sorted(parse_crtsh(json.loads(payload), domain))[:MAX_DISCOVERED_HOSTS]:
                found.setdefault(host, set()).add("crt.sh")
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"Certificate Transparency lookup failed: {type(exc).__name__}")
        if mode == "active":
            for prefix in WORDLIST:
                found.setdefault(f"{prefix}.{domain}", set()).add("wordlist")

        # The root plus CT names and the fixed wordlist all count toward one
        # predictable upper bound for DNS, HTTP, and TLS work.
        found = dict(sorted(found.items())[:MAX_DISCOVERED_HOSTS])

        semaphore = asyncio.Semaphore(concurrency)

        async def process(host: str, sources: set[str]) -> Asset:
            async with semaphore:
                records = await resolve_dns(host)
                addresses = records.a + records.aaaa
                if not addresses or not all(is_public_address(ip) for ip in addresses):
                    return Asset(
                        hostname=host,
                        source=sorted(sources),
                        dns=records,
                        risk_reasons=["No public IP address resolved; network probing skipped"],
                    )
                if mode == "passive":
                    return Asset(
                        hostname=host,
                        source=sorted(sources),
                        dns=records,
                        risk_reasons=["Passive mode: HTTP and TLS inspection skipped"],
                    )
                probe = await probe_http(host, client)
                tls = await inspect_tls(host)
                headers = probe.pop("headers", [])
                risk, reasons = risk_for(headers, tls, probe.get("live", False))
                fields = {
                    key: value
                    for key, value in probe.items()
                    if key in {"live", "url", "status_code", "server", "title", "redirect_url", "latency_ms"}
                }
                return Asset(
                    hostname=host,
                    source=sorted(sources),
                    dns=records,
                    tls=tls,
                    headers=headers,
                    risk=risk,
                    risk_reasons=reasons,
                    **fields,
                )

        assets = await asyncio.gather(*(process(host, sources) for host, sources in sorted(found.items())))
    return ReconReport(
        domain=domain,
        mode=mode,
        scanned_at=datetime.now(timezone.utc),
        duration_seconds=round(time.perf_counter() - started, 2),
        assets=assets,
        errors=errors,
    )
