from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app import main
from app.models import HeaderFinding, ScanRequest, TLSMetadata, validate_domain
from app.recon import parse_crtsh, probe_http, resolve_dns, risk_for


@pytest.mark.parametrize("value, expected", [("Example.COM", "example.com"), ("sub.example.org.", "sub.example.org")])
def test_domain_normalization(value: str, expected: str) -> None:
    assert validate_domain(value) == expected
    assert ScanRequest(domain=value).domain == expected


@pytest.mark.parametrize(
    "value", ["", "localhost", "127.0.0.1", "https://example.com", "bad..example.com", "-bad.com", "example.c"]
)
def test_domain_validation_rejects_invalid_inputs(value: str) -> None:
    with pytest.raises(ValueError):
        validate_domain(value)


def test_crtsh_parsing_limits_results_to_domain() -> None:
    payload = [
        {"name_value": "www.example.com\n*.api.example.com\nattackerexample.com\nexample.net"},
        {"name_value": "invalid..example.com"},
        {"other": "ignored"},
    ]
    assert parse_crtsh(payload, "example.com") == {"www.example.com", "api.example.com"}
    assert parse_crtsh({"not": "a list"}, "example.com") == set()


def test_risk_scoring_header_and_tls_findings() -> None:
    headers = [
        HeaderFinding(name=name, present=(name == "x-frame-options"))
        for name in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
        )
    ]
    risk, reasons = risk_for(headers, TLSMetadata(expired=True), True)
    assert risk == "High"
    assert "TLS certificate is expired" in reasons
    safe = [HeaderFinding(name=name, present=True) for name in ("hsts", "csp", "xfo", "xcto")]
    assert risk_for(safe, TLSMetadata(available=True), True)[0] == "Low"


@pytest.mark.asyncio
async def test_dns_resolution_uses_async_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    class Answer:
        def __init__(self, values: list[str]):
            self.values, self.rrset = values, values

        def __iter__(self):
            return iter(self.values)

    class Resolver:
        async def resolve(self, hostname: str, record: str, **kwargs: object) -> Answer:
            return Answer({"A": ["203.0.113.5"], "AAAA": ["2001:db8::5"], "CNAME": ["edge.example.com."]}[record])

    records = await resolve_dns("www.example.com", Resolver())  # type: ignore[arg-type]
    assert records.a == ["203.0.113.5"]
    assert records.aaaa == ["2001:db8::5"]
    assert records.cname == ["edge.example.com"]


@pytest.mark.asyncio
async def test_http_probe_extracts_service_and_headers() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"server": "test-server", "content-security-policy": "default-src 'self'"},
            text="<html><title>Example service</title></html>",
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_http("example.com", client)
    assert result["live"] is True
    assert result["status_code"] == 200
    assert result["server"] == "test-server"
    assert result["title"] == "Example service"
    assert next(h for h in result["headers"] if h.name == "content-security-policy").present


@pytest.mark.asyncio
async def test_tls_inspection_can_be_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import recon

    expiry = datetime.now(timezone.utc) + timedelta(days=365)
    not_after = expiry.strftime("%b %d %H:%M:%S %Y GMT")
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("commonName", "Test CA"),),),
        "notAfter": not_after,
    }

    class Peer:
        def __enter__(self) -> Peer:  # noqa: PYI034
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def getpeercert(self) -> dict[str, object]:
            return cert

    class Context:
        def wrap_socket(self, raw: object, server_hostname: str) -> Peer:
            return Peer()

    class Raw:
        def __enter__(self) -> Raw:  # noqa: PYI034
            return self

        def __exit__(self, *args: object) -> None:
            pass

    monkeypatch.setattr(recon.socket, "create_connection", lambda *args, **kwargs: Raw())
    monkeypatch.setattr(recon.ssl, "create_default_context", lambda: Context())
    metadata = await recon.inspect_tls("example.com")
    assert metadata.available is True
    assert metadata.subject_cn == "example.com"
    assert metadata.issuer == "commonName=Test CA"
    assert metadata.expired is False


@pytest.mark.asyncio
async def test_fastapi_scan_demo_and_export(monkeypatch: pytest.MonkeyPatch) -> None:
    application: FastAPI = main.app
    main.latest_report = None
    no_report = await AsyncClient(transport=ASGITransport(app=application), base_url="http://test").get(
        "/api/report/export"
    )
    assert no_report.status_code == 404

    async def fake_scan(domain: str, mode: str) -> main.ReconReport:
        return main.demo_report().model_copy(update={"domain": domain, "mode": mode})  # type: ignore[return-value]

    monkeypatch.setattr(main, "run_scan", fake_scan)
    async with AsyncClient(transport=ASGITransport(app=application), base_url="http://test") as client:
        bad = await client.post("/api/scan", json={"domain": "localhost", "mode": "active"})
        assert bad.status_code == 422
        scanned = await client.post("/api/scan", json={"domain": "example.com", "mode": "passive"})
        assert scanned.status_code == 200
        assert scanned.json()["domain"] == "example.com"
        demo = await client.post("/api/demo")
        assert demo.status_code == 200 and demo.json()["mode"] == "demo"
        exported = await client.get("/api/report/export?format=json")
        assert exported.status_code == 200
        assert "attachment" in exported.headers["content-disposition"]


@pytest.mark.asyncio
async def test_homepage_uses_request_template_signature() -> None:
    async with AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get("/")
    assert response.status_code == 200
    assert "ReconScope ASM" in response.text
