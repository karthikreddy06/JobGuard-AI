from datetime import UTC, datetime
import json
import unittest
from unittest.mock import patch

import httpx

from jobguard.careers import CareersResult, investigate_careers
from jobguard.extraction import extract_offer
from jobguard.investigation import Status, investigate
from jobguard.models import DNSStatus, DomainCheck
from jobguard.public_web import PublicResponse, PublicWebError, public_ip, public_url
from jobguard.records import CompanyRecord, Registration, research_company
from jobguard.samples import SAMPLES


def response(url, data, status=200):
    if isinstance(data, dict):
        return PublicResponse(url, status, "application/json", json.dumps(data).encode())
    return PublicResponse(url, status, "text/html", data.encode())


class InvestigationTests(unittest.TestCase):
    @patch("jobguard.extraction.groq_json")
    def test_model_output_requires_verbatim_evidence_and_known_tools(self, groq):
        offer = "Company: Example Corp\nRole: Analyst\nFrom: jobs@employer.com\nPay a training fee."
        groq.return_value = {
            "company": "Invented LLC", "role": "Analyst", "recruiter_email": "applicant@other.com",
            "claims": ["Pay a training fee.", "Invented claim"], "tools": ["company", "shell", "dns", "dns"],
        }
        fields = extract_offer(offer, key="test")
        self.assertEqual(fields.company, "Example Corp")
        self.assertEqual(fields.recruiter_email, "jobs@employer.com")
        self.assertEqual(fields.claims, ("Pay a training fee.",))
        self.assertEqual(fields.proposed_tools, ("company", "dns"))
        groq.side_effect = httpx.ReadTimeout("timeout")
        self.assertIn("Groq unavailable", extract_offer(offer, key="test").mode)

    @patch("jobguard.investigation.investigate_careers")
    @patch("jobguard.investigation.research_company")
    def test_listing_alone_never_verifies_the_offer(self, research, careers):
        research.return_value = CompanyRecord("Public company entry.", "https://www.wikidata.org/wiki/Q4778915",
                                              "https://www.cloudflare.com/", "Cloudflare")
        careers.return_value = CareersResult(
            "Matching job title.", "https://www.cloudflare.com/careers/",
            "https://boards.greenhouse.io/cloudflare/jobs/8495039", "Analyst Relations Director",
            "https://boards-api.greenhouse.io/v1/boards/cloudflare/jobs",
        )
        events = []
        genuine = investigate(SAMPLES["Genuine public posting snapshot"], on_activity=events.append)
        suspicious = investigate(SAMPLES["Suspicious company impersonation"])
        self.assertEqual(genuine.verdict, "Posting corroborated")
        self.assertEqual(suspicious.verdict, "High concern")
        for report in (genuine, suspicious):
            self.assertTrue(any(
                item.status == Status.VERIFIED and item.title == "Matching public job posting"
                and item.url in report.to_text() for item in report.evidence
            ))
            self.assertTrue(any(
                item.status == Status.UNVERIFIED and "authenticity" in item.title for item in report.evidence
            ))
        self.assertEqual(tuple(events), genuine.activities)

    @patch("jobguard.investigation.registration_for")
    @patch("jobguard.investigation.research_company")
    @patch("jobguard.extraction.groq_json")
    def test_live_planning_is_bounded_and_recent_registration_is_a_signal(self, groq, research, rdap):
        groq.return_value = {"tools": ["registration", "company", "dns", "fetch"]}
        research.return_value = CompanyRecord("Source unavailable.", "https://www.wikidata.org/")
        rdap.return_value = Registration(
            "example-recruiter.com", "Observed registration.", "https://rdap.verisign.com/",
            datetime.now(UTC), True,
        )
        with patch("jobguard.domain._check_domain", return_value=DomainCheck("example-recruiter.com", DNSStatus.MX)):
            report = investigate(
                "Company: Test Example\nRole: Writer\nFrom: hr@example-recruiter.com", groq_key="mock",
            )
        self.assertTrue(any(event.message.startswith("Groq-assisted tool plan: RDAP") for event in report.activities))
        self.assertTrue(any(item.status == Status.SUSPICIOUS and "Recent domain" in item.title for item in report.evidence))
        self.assertTrue(any(item.status == Status.UNVERIFIED and "directory" in item.title for item in report.evidence))

    @patch("jobguard.investigation.research_company")
    def test_offline_mode_skips_public_sources(self, research):
        report = investigate(SAMPLES["Genuine public posting snapshot"], live=False)
        research.assert_not_called()
        self.assertEqual(report.verdict, "Verification incomplete")


class PublicSourceTests(unittest.TestCase):
    @patch("jobguard.records.fetch")
    def test_public_company_service_failure(self, fetch):
        fetch.side_effect = PublicWebError("unavailable")
        result = research_company("Cloudflare")
        self.assertFalse(result.title)
        self.assertIn("unavailable", result.note)

    @patch("jobguard.careers.fetch")
    def test_greenhouse_handle_must_be_discovered_on_careers_page(self, fetch):
        def source(url, **kwargs):
            if url.endswith("/robots.txt"):
                return response(url, "", 404)
            if url == "https://company.com/":
                return response(url, '<a href="/careers/">Careers</a>')
            if url == "https://company.com/careers/":
                return response(url, '<a href="https://job-boards.greenhouse.io/company">Jobs</a>')
            if url == "https://boards-api.greenhouse.io/v1/boards/company/jobs":
                return response(url, {"jobs": [
                    {"title": "Analyst", "absolute_url": "https://job-boards.greenhouse.io/other/jobs/1"},
                    {"title": "Analyst", "absolute_url": "https://job-boards.greenhouse.io/company/jobs/2"},
                ]})
            return response(url, "", 404)

        fetch.side_effect = source
        found = investigate_careers("https://company.com/", "Analyst")
        self.assertTrue(found.listing.endswith("/company/jobs/2"))

    @patch("jobguard.careers.fetch")
    def test_robots_disallows_careers_fetch(self, fetch):
        def source(url, **kwargs):
            if url.endswith("/robots.txt"):
                return response(url, "User-agent: *\nDisallow: /")
            self.fail("A disallowed page was fetched")
        fetch.side_effect = source
        self.assertFalse(investigate_careers("https://company.com/", "Analyst").listing)

    def test_nonpublic_destinations_are_rejected(self):
        for value in ("127.0.0.1", "169.254.169.254", "100.64.1.2", "::ffff:192.168.1.2", "64:ff9b::7f00:1", "ff02::1"):
            with self.subTest(value=value), self.assertRaises(PublicWebError):
                public_ip(value)
        for value in ("https://test.local/", "http://example.org/", "https://localhost/",
                      "https://user@company.com/", "https://company.com:8443/", "https://company.com//x"):
            with self.subTest(value=value), self.assertRaises(PublicWebError):
                public_url(value)
