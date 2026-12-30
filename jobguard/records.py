"""Public company and domain registration records."""

from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
import re
from urllib.parse import urlencode, urlsplit

from .domain import is_reserved
from .public_web import PSL, PublicWebError, fetch, public_url, registered_domain

IANA = "https://data.iana.org/rdap/dns.json"
WIKIDATA_API = "https://www.wikidata.org/w/api.php"


@dataclass(frozen=True)
class CompanyRecord:
    note: str
    source: str
    website: str = ""
    title: str = ""


@dataclass(frozen=True)
class Registration:
    domain: str
    note: str
    source: str
    created: datetime | None = None
    found: bool = False


def _name(value: str) -> str:
    return re.sub(r"[^\w]+", " ", value.casefold()).strip()


def research_company(company: str) -> CompanyRecord:
    query = WIKIDATA_API + "?" + urlencode({
        "action": "wbsearchentities", "search": company, "language": "en",
        "format": "json", "type": "item", "limit": 6,
    })
    search_page = "https://www.wikidata.org/wiki/Special:Search?" + urlencode({"search": company})
    try:
        results = fetch(query, limit=120_000).json()["search"]
        exact = [
            result for result in results
            if re.fullmatch(r"Q\d+", result["id"]) and _name(company) in {
                _name(result["label"]), _name(result.get("match", {}).get("text", "")),
            }
        ]
    except (PublicWebError, KeyError, TypeError, AttributeError):
        return CompanyRecord("Wikidata search was unavailable.", search_page)
    if len(exact) > 1:
        organization = re.compile(r"\b(?:company|corporation|organisation|organization|firm|agency|university|foundation|nonprofit|business)\b", re.I)
        described = [item for item in exact if organization.search(item.get("description") or "")]
        if len(described) == 1:
            exact = described
    if len(exact) != 1:
        note = "Several Wikidata entries matched the name." if exact else "No exact name match appeared in the Wikidata results."
        return CompanyRecord(note, search_page)

    item = exact[0]
    entity = item["id"]
    page = f"https://www.wikidata.org/wiki/{entity}"
    note = f"Wikidata returned {item['label']!r}"
    if item.get("description"):
        note += f" ({item['description'][:200]})"
    note += ". This is a public directory match by name."
    try:
        url = WIKIDATA_API + "?" + urlencode({
            "action": "wbgetclaims", "entity": entity, "property": "P856", "format": "json",
        })
        statements = fetch(url, limit=100_000).json()["claims"].get("P856", [])
        websites = []
        for statement in statements:
            if statement.get("rank") == "deprecated" or "P582" in statement.get("qualifiers", {}):
                continue
            try:
                raw = statement["mainsnak"]["datavalue"]["value"]
                # A directory entry may describe a website using an old HTTP URL.
                website = public_url("https://" + raw[7:] if raw.startswith("http://") else raw)
            except (PublicWebError, KeyError, TypeError, AttributeError):
                continue
            address = urlsplit(website)
            websites.append((statement.get("rank"), address._replace(query="", fragment="").geturl()))
    except (PublicWebError, KeyError, TypeError, AttributeError):
        return CompanyRecord(note + " Official website data was unavailable.", page, title=item["label"])

    proposed = [site for rank, site in websites if rank == "preferred"] or [site for _, site in websites]
    if len({PSL.privatesuffix(urlsplit(site).hostname) for site in proposed}) != 1:
        return CompanyRecord(note + " No single website could be established from the record.", page, title=item["label"])
    return CompanyRecord(note + " The record lists the website used in this investigation.", page, proposed[0], item["label"])


@lru_cache(maxsize=16)
def _bootstrap(hour: int) -> dict[str, str]:
    services = fetch(IANA, limit=180_000).json()["services"]
    return {
        suffix.lower(): url
        for suffixes, urls in services
        if (url := next((item for item in urls if item.startswith("https://")), ""))
        for suffix in suffixes
    }


def registration_for(host: str) -> Registration:
    domain = registered_domain(host)
    if is_reserved(host) or not domain:
        return Registration(host, "A public registration lookup was skipped for this namespace.", "")
    source = IANA
    try:
        registry = _bootstrap(int(datetime.now(UTC).timestamp()) // 3600)
        labels = domain.split(".")
        base = next(
            (registry[suffix] for index in range(len(labels))
             if (suffix := ".".join(labels[index:])) in registry),
            "",
        )
        if not base:
            return Registration(domain, "IANA lists no supported HTTPS RDAP service for this suffix.", source)
        source = public_url(base.rstrip("/") + "/domain/" + domain)
        response = fetch(source)
        if response.status == 404:
            return Registration(domain, "The registry returned HTTP 404 for the domain query.", source)
        record = response.json()
        if record.get("objectClassName") != "domain" or record.get("ldhName", "").lower().rstrip(".") != domain:
            raise PublicWebError("Registry returned a different or unsupported domain record.")
        created = None
        for event in record.get("events", []):
            if event.get("eventAction") != "registration":
                continue
            try:
                date = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                if date.tzinfo and date <= datetime.now(UTC):
                    created = date
                    break
            except (ValueError, KeyError, AttributeError):
                continue
    except (PublicWebError, KeyError, TypeError, AttributeError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, PublicWebError) else "Unexpected registry response."
        return Registration(domain, f"RDAP was inconclusive. {reason}", source)
    note = f"Registry returned a domain record for {domain}."
    if created:
        note += f" Registration date: {created.date().isoformat()}."
    else:
        note += " No usable registration date was published."
    return Registration(domain, note, source, created, True)
