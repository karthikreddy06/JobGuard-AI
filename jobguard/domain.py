"""Domain agent: run bounded DNS lookups using the configured resolver."""

from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from .models import DomainCheck, DNSStatus, Finding, Source

MAX_DOMAINS = 4
RESERVED_SUFFIXES = (
    "example", "invalid", "localhost", "test", "local", "internal", "lan", "onion",
    "home.arpa", "example.com", "example.net", "example.org",
)
NEGATIVE = {
    DNSStatus.NXDOMAIN: 22,
    DNSStatus.NULL_MX: 18,
    DNSStatus.NO_ROUTE: 14,
}


def _check_domain(domain: str) -> DomainCheck:
    try:
        resolver = dns.resolver.Resolver()
        mx = resolver.resolve(domain, "MX", lifetime=1.8, search=False, raise_on_no_answer=False)
        if mx.rrset:
            if len(mx) == 1 and mx[0].exchange.to_text() == "." and mx[0].preference == 0:
                return DomainCheck(domain, DNSStatus.NULL_MX, "MX 0 .")
            exchanges = sorted(record.exchange.to_text() for record in mx if record.exchange.to_text() != ".")
            if exchanges:
                return DomainCheck(domain, DNSStatus.MX, ", ".join(exchanges[:4]))
            return DomainCheck(domain, DNSStatus.UNAVAILABLE, "Unexpected MX response.")
        # With no MX, SMTP can deliver directly to a domain with an A or AAAA record.
        failures = []
        for record_type in ("A", "AAAA"):
            try:
                answer = resolver.resolve(
                    domain, record_type, lifetime=1.2, search=False, raise_on_no_answer=False,
                )
            except (dns.exception.DNSException, OSError):
                failures.append(record_type)
                continue
            if answer.rrset:
                return DomainCheck(domain, DNSStatus.IMPLICIT, f"{record_type} record returned")
        if failures:
            return DomainCheck(domain, DNSStatus.UNAVAILABLE, "Address queries incomplete.")
        return DomainCheck(domain, DNSStatus.NO_ROUTE)
    except dns.resolver.NXDOMAIN:
        return DomainCheck(domain, DNSStatus.NXDOMAIN)
    except (dns.exception.DNSException, OSError):
        return DomainCheck(domain, DNSStatus.UNAVAILABLE, "Resolver could not complete the lookup.")


def is_reserved(domain: str) -> bool:
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in RESERVED_SUFFIXES)


def analyze_domains(
    domains: tuple[str, ...], live_dns: bool,
) -> tuple[tuple[DomainCheck, ...], tuple[Finding, ...], int]:
    selected = domains[:MAX_DOMAINS]
    pending = [domain for domain in selected if live_dns and not is_reserved(domain)]
    checked = {}
    if pending:
        with ThreadPoolExecutor(max_workers=len(pending)) as executor:
            checked = dict(zip(pending, executor.map(_check_domain, pending), strict=True))

    checks = []
    for domain in selected:
        if is_reserved(domain):
            checks.append(DomainCheck(domain, DNSStatus.RESERVED))
        elif domain in checked:
            checks.append(checked[domain])
        else:
            checks.append(DomainCheck(domain, DNSStatus.OFFLINE))

    # Score the strongest domain issue once so multiple addresses don't multiply its weight.
    strongest = max(checks, key=lambda check: NEGATIVE.get(check.status, 0), default=None)
    findings = ()
    if strongest and strongest.status in NEGATIVE:
        findings = (Finding(
            "mail_routing", "Mail routing concern", NEGATIVE[strongest.status],
            "The resolver found a potential inbound mail issue. DNS can change; confirm the address independently.",
            f"{strongest.domain} · {strongest.status.value}", Source.DNS,
        ),)
    return tuple(checks), findings, len(domains) - len(selected)
