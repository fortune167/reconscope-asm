"""Validated API schemas for ReconScope ASM."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def validate_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if not domain or len(domain) > 253 or "://" in domain or "/" in domain:
        raise ValueError("Enter a valid domain name, such as example.com")
    labels = domain.split(".")
    if len(labels) < 2 or domain in {"localhost", "local"}:
        raise ValueError("A public fully qualified domain name is required")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise ValueError("Domain labels must be 1–63 characters and cannot start or end with a hyphen")
        if not label.isascii() or not all(ch.isalnum() or ch == "-" for ch in label):
            raise ValueError("Domain must contain valid ASCII DNS labels")
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        raise ValueError("Domain must have a valid top-level domain")
    return domain


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanRequest(StrictModel):
    domain: str = Field(min_length=3, max_length=253)
    mode: Literal["passive", "active"] = "passive"

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return validate_domain(value)


class DNSRecords(StrictModel):
    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    cname: list[str] = Field(default_factory=list)


class TLSMetadata(StrictModel):
    available: bool = False
    issuer: str | None = None
    subject_cn: str | None = None
    expires_at: datetime | None = None
    days_remaining: int | None = None
    expired: bool = False
    expiring_soon: bool = False
    error: str | None = None


class HeaderFinding(StrictModel):
    name: str
    present: bool
    value: str | None = None


class Asset(StrictModel):
    hostname: str
    source: list[Literal["crt.sh", "wordlist", "root"]] = Field(default_factory=list)
    dns: DNSRecords = Field(default_factory=DNSRecords)
    live: bool = False
    url: str | None = None
    status_code: int | None = None
    server: str | None = None
    title: str | None = None
    redirect_url: str | None = None
    latency_ms: float | None = None
    tls: TLSMetadata = Field(default_factory=TLSMetadata)
    headers: list[HeaderFinding] = Field(default_factory=list)
    risk: Literal["Low", "Medium", "High"] = "Medium"
    risk_reasons: list[str] = Field(default_factory=list)


class ReconReport(StrictModel):
    domain: str
    mode: Literal["passive", "active", "demo"]
    scanned_at: datetime
    duration_seconds: float
    assets: list[Asset]
    errors: list[str] = Field(default_factory=list)
