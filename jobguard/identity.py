"""Recruiter identity agent: inspect contact claims without verifying a person."""

import re

from .models import Finding, Source

EMAIL = re.compile(
    r"(?<![\w.+%-])[\w.!#$%&'*+/=?^`{|}~-]+@([\w-]+(?:[.。．｡][\w-]+)+)\b(?![-_])"
)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DOTS = str.maketrans("。．｡", "...")
PERSONAL = frozenset({
    "aol.com", "gmail.com", "googlemail.com", "gmx.com", "hotmail.com", "icloud.com",
    "live.com", "mail.com", "outlook.com", "pm.me", "proton.me", "protonmail.com",
    "yahoo.com", "ymail.com", "yandex.com", "zoho.com",
})


def normalize_domain(value: str) -> str:
    """Return an ASCII hostname or raise ValueError for an invalid domain."""
    try:
        name = value.strip().translate(DOTS).removesuffix(".").encode("idna").decode().lower()
    except UnicodeError as exc:
        raise ValueError("Use a domain such as company.example.") from exc
    parts = name.split(".")
    if (
        len(name) > 253 or len(parts) < 2 or not all(LABEL.fullmatch(part) for part in parts)
        or not parts[-1][0].isalpha()
    ):
        raise ValueError("Use a domain such as company.example.")
    return name


def analyze_identity(offer: str, trusted_domain: str) -> tuple[tuple[str, ...], tuple[Finding, ...]]:
    domains = {}
    for match in EMAIL.finditer(offer):
        try:
            domain = normalize_domain(match[1])
        except ValueError:
            continue
        domains.setdefault(domain, match[0])

    findings = []
    personal = sorted(domains.keys() & PERSONAL)
    if personal:
        findings.append(Finding(
            "personal_email", "Consumer email provider", 12,
            "A personal mailbox can be used legitimately. Confirm the recruiter through the employer.",
            ", ".join(personal[:4]), Source.CONTACT,
        ))
    if trusted_domain:
        mismatches = [
            domain for domain in domains
            if domain != trusted_domain and not domain.endswith("." + trusted_domain)
        ]
        if mismatches:
            comparison = f"{', '.join(mismatches[:4])} vs. {trusted_domain}"
            findings.append(Finding(
                "domain_mismatch", "Contact differs from your trusted domain", 20,
                "The pasted offer contains an address outside the domain you supplied. "
                "Confirm whether the employer uses that address or a staffing partner.",
                comparison, Source.CONTACT,
            ))
    return tuple(domains), tuple(findings)
