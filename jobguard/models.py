"""Typed findings shared by the agents."""

from dataclasses import dataclass
from enum import StrEnum


class Source(StrEnum):
    OFFER = "Offer text"
    CONTACT = "Contact analysis"
    DNS = "Live DNS"


class DNSStatus(StrEnum):
    MX = "MX records found"
    IMPLICIT = "Address records found, no MX"
    NULL_MX = "Null MX (declines email)"
    NXDOMAIN = "Domain returned NXDOMAIN"
    NO_ROUTE = "No MX or address records found"
    UNAVAILABLE = "DNS result unavailable"
    OFFLINE = "DNS turned off"
    RESERVED = "Reserved or private namespace"


@dataclass(frozen=True)
class Finding:
    code: str
    title: str
    points: int
    explanation: str
    evidence: str
    source: Source


@dataclass(frozen=True)
class DomainCheck:
    domain: str
    status: DNSStatus
    detail: str = ""


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]
    email_domains: tuple[str, ...]
    domains: tuple[DomainCheck, ...]
    omitted_domains: int
    score: int
    level: str
    action: str
    guidance_status: str
