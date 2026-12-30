"""Orchestrate the fraud, identity, domain, and verdict agents."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from .domain import analyze_domains
from .fraud import analyze_fraud
from .identity import analyze_identity, normalize_domain
from .models import Report
from .verdict import generate_verdict

MAX_OFFER_LENGTH = 15_000


def analyze_offer(
    offer: str,
    *,
    trusted_domain: str = "",
    live_dns: bool = False,
    preferred_domain: str = "",
    choose_action: Callable[[dict[str, str]], str] | None = None,
) -> Report:
    offer = offer.strip()
    if not offer:
        raise ValueError("Enter the job offer text to start a review.")
    if len(offer) > MAX_OFFER_LENGTH:
        raise ValueError(f"Keep the offer within {MAX_OFFER_LENGTH:,} characters.")
    domain = normalize_domain(trusted_domain) if trusted_domain.strip() else ""
    with ThreadPoolExecutor(max_workers=2) as executor:
        fraud = executor.submit(analyze_fraud, offer)
        domains, contact = executor.submit(analyze_identity, offer, domain).result()
        if preferred_domain in domains:
            domains = (preferred_domain, *(domain for domain in domains if domain != preferred_domain))
        dns_checks, dns_findings, omitted = analyze_domains(domains, live_dns)
    findings = tuple(sorted(fraud.result() + contact + dns_findings, key=lambda item: -item.points))
    score, level, action, status = generate_verdict(findings, len(offer), choose_action)
    return Report(findings, domains, dns_checks, omitted, score, level, action, status)
