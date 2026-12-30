"""Coordinate recruitment investigations and assemble auditable findings."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import urlencode, urlsplit

from .analysis import MAX_OFFER_LENGTH, analyze_offer
from .careers import investigate_careers
from .domain import MAX_DOMAINS, NEGATIVE, is_reserved
from .extraction import TOOLS, OfferDetails, extract_offer
from .identity import analyze_identity, normalize_domain
from .models import DNSStatus, Report
from .public_web import PSL, PublicWebError, public_url, registered_domain
from .records import CompanyRecord, registration_for, research_company
from .verdict import DEFAULT_MODEL

TOOL_NAMES = {
    "dns": "Mail DNS",
    "registration": "RDAP registration",
    "company": "Public company records",
    "careers": "Careers page and job board",
}
FRESH_DOMAIN_DAYS = 90


class Status(StrEnum):
    VERIFIED = "Verified"
    SUSPICIOUS = "Suspicious"
    UNVERIFIED = "Unverified"


@dataclass(frozen=True)
class Evidence:
    status: Status
    title: str
    detail: str
    source: str = ""
    url: str = ""


@dataclass(frozen=True)
class Activity:
    time: str
    message: str


@dataclass(frozen=True)
class Investigation:
    offer: OfferDetails
    screening: Report
    evidence: tuple[Evidence, ...]
    activities: tuple[Activity, ...]
    verdict: str
    summary: str
    started: datetime

    def to_text(self) -> str:
        lines = [
            "JOBGUARD AI | INVESTIGATION REPORT",
            self.started.isoformat(timespec="seconds"),
            "",
            self.verdict.upper(),
            self.summary,
            f"Next step: {self.screening.action}",
            f"Screening signal score: {self.screening.score}/100",
            "",
            "CLAIMED IN THE OFFER",
            f"Employer: {self.offer.company or 'Unavailable'}",
            f"Role: {self.offer.role or 'Unavailable'}",
            f"Recruiter email candidate: {self.offer.recruiter_email or 'Unavailable'}",
            f"Extraction mode: {self.offer.mode}",
        ]
        lines.extend(f"• {claim}" for claim in self.offer.claims)
        for status in Status:
            lines.extend(("", status.value.upper()))
            entries = [entry for entry in self.evidence if entry.status == status]
            if not entries:
                lines.append("No findings.")
            for entry in entries:
                lines.extend((f"• {entry.title}", f"  {entry.detail}"))
                if entry.source:
                    lines.append(f"  Source: {entry.source}" + (f" | {entry.url}" if entry.url else ""))
        lines.extend(("", "ACTIVITY (UTC)"))
        lines.extend(f"{event.time}  {event.message}" for event in self.activities)
        return "\n".join(lines) + "\n"


def _check_registration(hosts: tuple[str, ...]) -> tuple[Evidence, ...]:
    domains = tuple(dict.fromkeys(
        registered_domain(host) for host in hosts if not is_reserved(host) and registered_domain(host)
    ))
    evidence = []
    for domain in domains[:2]:
        record = registration_for(domain)
        evidence.append(Evidence(
            Status.VERIFIED if record.found else Status.UNVERIFIED,
            f"Registration · {record.domain}", record.note, "Authoritative RDAP or IANA bootstrap", record.source,
        ))
        if record.created and (datetime.now(UTC) - record.created).days < FRESH_DOMAIN_DAYS:
            evidence.append(Evidence(
                Status.SUSPICIOUS, f"Recent domain registration · {record.domain}",
                f"Registration is less than {FRESH_DOMAIN_DAYS} days old. Recent domains can belong to legitimate companies.",
                "Authoritative RDAP", record.source,
            ))
    if not domains:
        evidence.append(Evidence(Status.UNVERIFIED, "Domain registration", "No public registrable contact domain was available."))
    elif len(domains) > 2:
        evidence.append(Evidence(Status.UNVERIFIED, "Additional domain registrations", "Only two registrable contact domains were checked."))
    return tuple(evidence)


def _dns_evidence(screening: Report) -> tuple[Evidence, ...]:
    results = []
    for check in screening.domains:
        if check.status in NEGATIVE:
            status = Status.SUSPICIOUS
        elif check.status in (DNSStatus.MX, DNSStatus.IMPLICIT):
            status = Status.VERIFIED
        else:
            status = Status.UNVERIFIED
        link = ""
        if status != Status.UNVERIFIED:
            link = "https://dns.google/resolve?" + urlencode({"name": check.domain, "type": "MX"})
        results.append(Evidence(
            status, f"Mail DNS · {check.domain}", ". ".join(filter(None, (check.status.value, check.detail))),
            "Live configured resolver; link opens an independent MX lookup" if link else "Mail DNS", link,
        ))
    if screening.omitted_domains:
        results.append(Evidence(
            Status.UNVERIFIED, "Additional mail domains", f"Only the first {MAX_DOMAINS} email domains were checked.",
        ))
    return tuple(results)


def _conclusion(screening: Report, evidence: list[Evidence], listing: bool) -> tuple[str, str]:
    flags = sum(entry.status == Status.SUSPICIOUS for entry in evidence)
    if screening.score >= 55:
        return "High concern", "Multiple or strongly weighted warning signs were observed. Verify independently before taking action."
    if flags:
        return "Review before proceeding", "The investigation found warning signs that need independent follow-up."
    if listing:
        return "Posting corroborated", "A matching public posting was found through the employer site. The recruiter and offer terms remain unverified."
    return "Verification incomplete", "The available sources did not corroborate the specific job offer."


def investigate(
    offer: str,
    *,
    trusted_domain: str = "",
    live: bool = True,
    groq_key: str = "",
    groq_model: str = DEFAULT_MODEL,
    on_activity: Callable[[Activity], None] | None = None,
) -> Investigation:
    offer = offer.strip()
    if not offer:
        raise ValueError("Enter the job offer text to start a review.")
    if len(offer) > MAX_OFFER_LENGTH:
        raise ValueError(f"Keep the offer within {MAX_OFFER_LENGTH:,} characters.")
    trusted = normalize_domain(trusted_domain) if trusted_domain.strip() else ""
    started = datetime.now(UTC)
    events = []

    def log(message: str) -> None:
        event = Activity(datetime.now(UTC).strftime("%H:%M:%S"), message)
        events.append(event)
        if on_activity:
            on_activity(event)

    log("Extracting company, role, contact, and claims.")
    details = extract_offer(offer, key=groq_key, model=groq_model)
    log(details.mode + ".")
    hosts, _ = analyze_identity(offer, trusted)
    email_host = normalize_domain(details.recruiter_email.rsplit("@", 1)[1]) if details.recruiter_email else ""
    prioritized = tuple(dict.fromkeys(filter(None, (email_host, *hosts))))
    eligible = set()
    if live and hosts:
        eligible.update(("dns", "registration"))
    if live and details.company:
        eligible.add("company")
    if live and (details.company or trusted):
        eligible.add("careers")
    proposed = tuple(tool for tool in details.proposed_tools if tool in eligible)
    # Preserve baseline coverage even when the model omits an eligible check.
    ordered = tuple(dict.fromkeys((*proposed, *(tool for tool in TOOLS if tool in eligible))))
    log(
        ("Groq-assisted tool plan: " if proposed else "Local tool plan: ")
        + (", ".join(TOOL_NAMES[tool] for tool in ordered) if ordered else "no eligible public lookups")
        + ". Careers checks depend on an independently sourced site."
    )
    evidence = []
    listing = False
    company = None
    careers_future = None
    website = ""
    provenance = ""

    def start_careers(pool, record: CompanyRecord | None):
        nonlocal website, provenance
        if record and record.website:
            website, provenance = record.website, "Wikidata website statement"
        elif trusted:
            try:
                website = public_url("https://" + trusted)
                provenance = "User-supplied employer domain"
            except PublicWebError:
                pass
        if website:
            log("Checking the employer site's careers links and supported job boards.")
            return pool.submit(investigate_careers, website, details.role)
        log("Careers lookup skipped: no independently sourced employer site.")
        return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        work = {}
        if "dns" not in ordered:
            work[pool.submit(analyze_offer, offer, trusted_domain=trusted)] = "screening"
        for tool in ordered:
            if tool == "dns":
                log("Querying live mail DNS and screening the offer.")
                work[pool.submit(
                    analyze_offer, offer, trusted_domain=trusted, live_dns=True, preferred_domain=email_host,
                )] = "screening"
            elif tool == "registration":
                log("Looking up contact domains in authoritative RDAP.")
                work[pool.submit(_check_registration, prioritized)] = tool
            elif tool == "company":
                log("Searching for the company in Wikidata.")
                work[pool.submit(research_company, details.company)] = tool
        if "careers" in ordered and "company" not in ordered:
            careers_future = start_careers(pool, None)
        for task in as_completed(work):
            tool = work[task]
            result = task.result()
            if tool == "screening":
                screening = result
                evidence.extend(_dns_evidence(screening))
                log("Offer screening and mail DNS review complete.")
            elif tool == "registration":
                evidence.extend(result)
                log("RDAP review complete.")
            else:
                company = result
                evidence.append(Evidence(
                    Status.VERIFIED if company.title else Status.UNVERIFIED,
                    "Public company directory", company.note, "Wikidata", company.source,
                ))
                log("Public company search complete.")
                if "careers" in ordered:
                    careers_future = start_careers(pool, company)

        if careers_future:
            try:
                careers = careers_future.result()
            except PublicWebError:
                evidence.append(Evidence(Status.UNVERIFIED, "Careers investigation", "The referenced employer site could not be used.", provenance, website))
            else:
                listing = bool(careers.listing)
                evidence.append(Evidence(
                    Status.VERIFIED if listing else Status.UNVERIFIED, "Careers investigation", careers.note,
                    provenance, careers.source,
                ))
                if listing:
                    detail = f"Matching published title: {careers.listing_title}. The posting does not establish that this message came from the employer."
                    evidence.append(Evidence(Status.VERIFIED, "Matching public job posting", detail, "Employer-linked listing", careers.listing))
                    if careers.listing_source != careers.listing:
                        evidence.append(Evidence(Status.VERIFIED, "Posting data", "The linked source provided the matching posting details.", "Structured posting source", careers.listing_source))
            log("Careers investigation complete.")

    if "company" not in ordered:
        evidence.append(Evidence(Status.UNVERIFIED, "Public company research", "No company name was extracted or live lookups were disabled."))
    if not careers_future:
        evidence.append(Evidence(Status.UNVERIFIED, "Official careers listing", "No public careers source was checked."))
    if "dns" not in ordered and not screening.domains:
        evidence.append(Evidence(Status.UNVERIFIED, "Mail DNS and registration", "No email domain was available for investigation."))
    if "registration" not in ordered and hosts:
        evidence.append(Evidence(Status.UNVERIFIED, "Domain registration", "Live RDAP lookups were disabled."))

    if email_host and website and provenance == "Wikidata website statement":
        source_host = urlsplit(website).hostname
        if PSL.privatesuffix(email_host) != PSL.privatesuffix(source_host):
            evidence.append(Evidence(
                Status.SUSPICIOUS, "Recruiter domain differs from the public company website",
                f"The contact uses {email_host}; the directory lists {source_host}. Agencies and alternate corporate domains can be legitimate.",
                "Offer text and Wikidata", company.source,
            ))
    evidence.extend(
        Evidence(Status.SUSPICIOUS, item.title, f"{item.explanation}\nEvidence: {item.evidence}", item.source.value)
        for item in screening.findings if item.code != "mail_routing"
    )
    evidence.append(Evidence(
        Status.UNVERIFIED, "Recruiter identity and offer authenticity",
        "Public records and job listings do not establish who sent the message, whether the mailbox belongs to the recruiter, or whether the offer terms are authorized.",
    ))
    if not details.claims:
        details = replace(details, claims=tuple(
            item.evidence for item in screening.findings if item.source.value == "Offer text"
        ))
    verdict, summary = _conclusion(screening, evidence, listing)
    log("Evidence classified. Report ready.")
    return Investigation(details, screening, tuple(evidence), tuple(events), verdict, summary, started)
