"""Bounded HTTPS reads for public investigation sources."""

from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address
import json
import re
import socket
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import dns.exception
import dns.resolver
from publicsuffixlist import PublicSuffixList

from .domain import is_reserved
from .identity import normalize_domain

USER_AGENT = "JobGuardAI/0.2 (public recruitment investigation)"
PSL = PublicSuffixList(accept_unknown=False)
REGISTRY_PSL = PublicSuffixList(accept_unknown=False, only_icann=True)
IPV6_UNICAST = IPv6Network("2000::/3")
REDIRECTS = {301, 302, 303, 307, 308}


class PublicWebError(Exception):
    """A public resource could not be used."""


def registered_domain(domain: str) -> str | None:
    return REGISTRY_PSL.privatesuffix(domain)


def public_url(value: str) -> str:
    if len(value) > 1400 or re.search(r"[\\\s\x00-\x1f\x7f]", value):
        raise PublicWebError("Unsupported public URL.")
    try:
        url = urlsplit(value)
        host = normalize_domain(url.hostname or "")
        if url.scheme != "https" or url.username is not None or url.port not in (None, 443):
            raise ValueError
        if "%" in url.netloc or is_reserved(host) or not PSL.privatesuffix(host):
            raise ValueError
        target = (url.path or "/") + ("?" + url.query if url.query else "")
        target.encode("ascii")
        if target.startswith("//"):
            raise ValueError
    except ValueError as exc:
        raise PublicWebError("Only public HTTPS hostnames are supported.") from exc
    return urlunsplit(("https", host, url.path or "/", url.query, ""))


def public_ip(value: str) -> IPv4Address | IPv6Address:
    address = ip_address(value)
    if isinstance(address, IPv6Address):
        address = address.ipv4_mapped or address
    if (
        not address.is_global or address.is_multicast or address.is_reserved
        or (isinstance(address, IPv6Address) and (address not in IPV6_UNICAST or address.sixtofour or address.teredo))
    ):
        raise PublicWebError("DNS returned a non-public destination.")
    return address


def resolve_public(host: str) -> list[str]:
    try:
        resolver = dns.resolver.Resolver()
        addresses = []
        for kind in ("A", "AAAA"):
            try:
                answer = resolver.resolve(host, kind, search=False, lifetime=1.5, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN:
                break
            except (dns.exception.DNSException, OSError):
                continue
            addresses.extend(str(public_ip(record.address)) for record in answer)
    except (dns.exception.DNSException, OSError) as exc:
        raise PublicWebError("Public DNS lookup failed.") from exc
    if not addresses:
        raise PublicWebError("No public IP address could be resolved.")
    return addresses


class _PinnedHTTPS(HTTPSConnection):
    def __init__(self, host: str, address: str, timeout: float):
        super().__init__(host, timeout=timeout)
        self.address = address

    def connect(self) -> None:
        # Connect directly to the vetted IP. HTTPSConnection still verifies the host's certificate.
        sock = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


@dataclass(frozen=True)
class PublicResponse:
    url: str
    status: int
    content_type: str
    body: bytes

    def json(self) -> dict:
        if self.status != 200:
            raise PublicWebError(f"Source returned HTTP {self.status}.")
        try:
            payload = json.loads(self.body)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise PublicWebError("Source returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise PublicWebError("Source returned unexpected JSON.")
        return payload


def fetch(url: str, *, redirect_ok=None, limit: int = 1_500_000) -> PublicResponse:
    url = public_url(url)
    deadline = time.monotonic() + 8
    for _ in range(3):
        dest = urlsplit(url)
        response = location = None
        addresses = resolve_public(dest.hostname)
        for address in addresses[:2]:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            connection = _PinnedHTTPS(dest.hostname, address, min(remaining, 3.5))
            try:
                target = dest.path + ("?" + dest.query if dest.query else "")
                connection.request("GET", target, headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html, application/json, application/rdap+json, text/plain",
                    "Accept-Encoding": "identity",
                })
                with connection.getresponse() as result:
                    location = result.getheader("Location")
                    content_type = result.getheader("Content-Type", "").split(";")[0].lower()
                    body = bytearray()
                    if result.status == 200:
                        if result.getheader("Content-Encoding", "identity").lower() != "identity":
                            raise PublicWebError("Unsupported response encoding.")
                        while part := result.read1(65_536):
                            body.extend(part)
                            if len(body) > limit:
                                raise PublicWebError("Source exceeded the response size limit.")
                            if time.monotonic() > deadline:
                                raise PublicWebError("Source exceeded the response time limit.")
                    response = PublicResponse(url, result.status, content_type, bytes(body))
                break
            except (OSError, HTTPException):
                continue
            finally:
                connection.close()
        if response is None:
            raise PublicWebError("Source could not be reached over HTTPS.")
        if response.status not in REDIRECTS or not location or redirect_ok is None:
            return response
        redirected = public_url(urljoin(url, location))
        if not redirect_ok(redirected):
            raise PublicWebError("Source redirected outside the permitted site.")
        url = redirected
    raise PublicWebError("Source exceeded the redirect limit.")
