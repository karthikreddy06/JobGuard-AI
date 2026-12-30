"""Locate employer-linked careers pages and check structured posting data."""

from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from .public_web import PSL, PublicWebError, fetch, public_url

CAREERS_PATH = re.compile(r"(?:^|[./_-])(?:careers?|jobs?|vacancies|recruitment|open-roles)(?:[./_-]|$)", re.I)
GREENHOUSE = {"boards.greenhouse.io", "job-boards.greenhouse.io", "boards-api.greenhouse.io"}


@dataclass(frozen=True)
class CareersResult:
    note: str
    source: str
    listing: str = ""
    listing_title: str = ""
    listing_source: str = ""


class CareerLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.structured = []
        self.in_json_ld = False

    def handle_starttag(self, tag, attrs):
        if tag not in ("a", "iframe", "script"):
            return
        values = dict(attrs)
        if tag == "script" and (values.get("type") or "").lower() == "application/ld+json":
            self.in_json_ld = True
        value = values.get("href" if tag == "a" else "src")
        if value and len(self.links) < 600:
            self.links.append(value)

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_json_ld = False

    def handle_data(self, data):
        if self.in_json_ld and len(self.structured) < 12 and len(data) < 180_000:
            try:
                self.structured.append(json.loads(data))
            except (ValueError, RecursionError):
                pass


def _parse(response) -> tuple[list[str], list]:
    parser = CareerLinks()
    parser.feed(response.body.decode("utf-8", errors="replace"))
    urls = {}
    for value in parser.links:
        try:
            url = public_url(urljoin(response.url, value))
        except PublicWebError:
            continue
        urls[url] = None
    return list(urls), parser.structured


def _board(url: str) -> str:
    parts = urlsplit(url)
    if parts.hostname not in GREENHOUSE:
        return ""
    match = re.match(r"/([a-z0-9_-]{1,60})(?:/|$)", parts.path, flags=re.I)
    if not match or match[1] in {"embed", "v1", "v2"}:
        return ""
    return match[1]


def _title(value: str) -> str:
    return " ".join(re.findall(r"[^\W_]+", value.casefold()))


def _structured_title(blocks: list, role: str) -> str:
    nodes = []
    for block in blocks:
        nodes.extend(block if isinstance(block, list) else [block])
    for node in nodes[:100]:
        if isinstance(node, dict) and isinstance(node.get("@graph"), list):
            nodes.extend(node["@graph"][:100])
    for node in nodes[:200]:
        if not isinstance(node, dict):
            continue
        kinds = node.get("@type", [])
        if isinstance(kinds, str):
            kinds = [kinds]
        title = node.get("title", "")
        if not isinstance(kinds, list) or "JobPosting" not in kinds:
            continue
        if not isinstance(title, str) or _title(title) != _title(role):
            continue
        if expires := node.get("validThrough"):
            try:
                date = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                if date.date() < datetime.now(UTC).date():
                    continue
            except (ValueError, AttributeError):
                continue
        return title
    return ""


def investigate_careers(website: str, role: str) -> CareersResult:
    website = public_url(website)
    site = PSL.privatesuffix(urlsplit(website).hostname)
    policy = {}

    def same_site(url: str) -> bool:
        return PSL.privatesuffix(urlsplit(url).hostname) == site

    def allowed(url: str) -> bool:
        host = urlsplit(url).netloc
        if host not in policy:
            try:
                response = fetch(
                    f"https://{host}/robots.txt", limit=256_000,
                    redirect_ok=lambda dest: urlsplit(dest).netloc == host,
                )
                robots = RobotFileParser()
                if response.status == 200:
                    robots.parse(response.body.decode("utf-8", errors="replace").splitlines())
                    policy[host] = robots
                else:
                    policy[host] = response.status in (404, 410)
            except PublicWebError:
                policy[host] = False
        rules = policy[host]
        return rules if isinstance(rules, bool) else rules.can_fetch("JobGuardAI", url)

    def load(url: str):
        if not allowed(url):
            return None
        try:
            result = fetch(url, redirect_ok=lambda dest: same_site(dest) and allowed(dest))
        except PublicWebError:
            return None
        if result.status == 200 and result.content_type in {"text/html", "application/xhtml+xml"}:
            return result
        return None

    home = load(website)
    if home:
        website = home.url
    paths = ("/careers/", "/jobs/", "/about/careers/")
    pending = deque([website, *(urljoin(website, path) for path in paths)])
    first_page = ""
    board_failed = False
    checked = set()
    while pending and len(checked) < 6:
        url = pending.popleft()
        if url in checked:
            continue
        checked.add(url)
        page = home if home and url == home.url else load(url)
        if not page:
            continue
        if page.url != website or CAREERS_PATH.search(urlsplit(page.url).path):
            first_page = first_page or page.url
        links, structured = _parse(page)
        next_pages = [
            link for link in links
            if link not in checked and same_site(link)
            and CAREERS_PATH.search(urlsplit(link).hostname + urlsplit(link).path)
        ]
        pending.extendleft(reversed(next_pages[:3]))
        if role and (title := _structured_title(structured, role)):
            return CareersResult(
                "Structured JobPosting data on the employer site matches the offered job title.",
                page.url, page.url, title, page.url,
            )
        boards = list(dict.fromkeys(filter(None, map(_board, links))))
        if not role or not boards:
            continue
        for board in boards[:2]:
            api = f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs"
            try:
                jobs = fetch(api).json()["jobs"]
                for job in jobs:
                    if _title(job["title"]) != _title(role):
                        continue
                    listing = public_url(job["absolute_url"])
                    if _board(listing) != board:
                        continue
                    return CareersResult(
                        "The company site linked this Greenhouse board, which returned a matching job title.",
                        page.url, listing, job["title"], api,
                    )
            except (PublicWebError, KeyError, TypeError, AttributeError):
                board_failed = True

    if board_failed:
        note = "An employer-linked job board was found, but its public listings could not be read."
    elif first_page:
        note = "A candidate careers page was reachable. No matching structured posting was corroborated."
        if not role:
            note = "A candidate careers page was reachable. No job title was available to compare."
    else:
        note = "No usable careers page was found within the checks. Access restrictions, redirects, or a scripted site may limit results."
    return CareersResult(note, first_page or website)
