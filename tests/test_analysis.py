import unittest
from unittest.mock import Mock, patch

import dns.resolver

from jobguard.analysis import MAX_OFFER_LENGTH, analyze_offer
from jobguard.domain import _check_domain
from jobguard.models import DNSStatus, Source
from jobguard.samples import SAMPLES


class AnalysisTests(unittest.TestCase):
    def test_samples_have_expected_levels_and_real_excerpts(self):
        for name, level in {
            "Upfront fee": "High risk",
            "Fake check": "High risk",
            "Routine interview": "Low observed risk",
        }.items():
            with self.subTest(name=name):
                offer = SAMPLES[name]
                report = analyze_offer(offer)
                self.assertEqual(report.level, level)
                for item in report.findings:
                    if item.source == Source.OFFER:
                        self.assertIn(item.evidence, offer)
                self.assertEqual(report.domains[0].status, DNSStatus.RESERVED)

    def test_each_pattern_scores_once_and_negation_is_respected(self):
        report = analyze_offer("Do not pay a fee upfront. Pay the training fee. Pay the training fee.")
        self.assertEqual(report.score, 40)
        self.assertEqual(report.findings[0].evidence, "Pay the training fee")
        self.assertEqual(analyze_offer("We will never ask you to send bank details.").score, 0)

    def test_score_is_capped_without_discarding_evidence(self):
        offer = SAMPLES["Upfront fee"] + " Upload your passport. Pay with gift cards."
        report = analyze_offer(offer)
        self.assertGreater(sum(item.points for item in report.findings), 100)
        self.assertEqual(report.score, 100)

    def test_limit_and_validation(self):
        for offer in (" ", "a" * (MAX_OFFER_LENGTH + 1)):
            with self.subTest(length=len(offer)), self.assertRaises(ValueError):
                analyze_offer(offer)
        with self.assertRaises(ValueError):
            analyze_offer("offer", trusted_domain="https://company.example/jobs")
        self.assertEqual(analyze_offer("Please call.").level, "Limited evidence")

    def test_domain_comparison_anchors_on_label_boundary(self):
        report = analyze_offer(
            "Contacts: jobs@EU.COMPANY.EXAMPLE, hr@fake-company.example and hr@gmail.com.",
            trusted_domain=" Company.Example. ",
        )
        self.assertEqual(report.email_domains, ("eu.company.example", "fake-company.example", "gmail.com"))
        mismatch = next(item for item in report.findings if item.code == "domain_mismatch")
        self.assertIn("fake-company.example", mismatch.evidence)
        self.assertNotIn("eu.company.example", mismatch.evidence)
        self.assertEqual(report.score, 32)

    def test_idn_and_duplicate_domains(self):
        report = analyze_offer("Contact us at hr@bücher.de and jobs@xn--bcher-kva.de.")
        self.assertEqual(report.email_domains, ("xn--bcher-kva.de",))
        self.assertEqual(report.domains[0].status, DNSStatus.OFFLINE)

    def test_dns_limit_and_no_offline_queries(self):
        offer = " ".join(f"hr@dept{i}.sample-company.com" for i in range(6))
        with patch("jobguard.domain._check_domain") as check:
            report = analyze_offer(offer)
        check.assert_not_called()
        self.assertEqual(report.omitted_domains, 2)
        self.assertEqual(len(report.domains), 4)

    def test_failed_dns_is_unavailable_and_has_no_points(self):
        with patch("jobguard.domain.dns.resolver.Resolver") as resolver:
            resolver.return_value.resolve.side_effect = dns.resolver.NoNameservers
            report = analyze_offer("Contact us at hiring@unexpected-domain.com", live_dns=True)
        self.assertEqual(report.domains[0].status, DNSStatus.UNAVAILABLE)
        self.assertEqual(report.score, 0)

    def test_nxdomain_is_scored_only_once(self):
        with patch("jobguard.domain.dns.resolver.Resolver") as resolver:
            resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN
            report = analyze_offer("Contact a@one-domain.com or b@other-domain.com.", live_dns=True)
        self.assertEqual(report.score, 22)
        self.assertTrue(all(check.status == DNSStatus.NXDOMAIN for check in report.domains))
        self.assertEqual(report.findings[0].source, Source.DNS)

    def test_mx_null_and_address_fallback(self):
        class MXAnswer(list):
            rrset = True

        record = Mock(preference=10)
        record.exchange.to_text.return_value = "mail.some-domain.com."
        with patch("jobguard.domain.dns.resolver.Resolver") as resolver:
            resolver.return_value.resolve.return_value = MXAnswer([record])
            self.assertEqual(_check_domain("some-domain.com").status, DNSStatus.MX)
            record.preference = 0
            record.exchange.to_text.return_value = "."
            self.assertEqual(_check_domain("some-domain.com").status, DNSStatus.NULL_MX)
            resolver.return_value.resolve.side_effect = [
                Mock(rrset=None), dns.resolver.NoNameservers, Mock(rrset=True),
            ]
            self.assertEqual(_check_domain("some-domain.com").status, DNSStatus.IMPLICIT)
            resolver.return_value.resolve.side_effect = [Mock(rrset=None)] * 3
            self.assertEqual(_check_domain("some-domain.com").status, DNSStatus.NO_ROUTE)

    def test_groq_selection_cannot_change_evidence_and_score(self):
        offer = SAMPLES["Upfront fee"]
        local = analyze_offer(offer)
        choose = Mock(return_value="messaging")
        assisted = analyze_offer(offer, choose_action=choose)
        self.assertEqual(assisted.score, local.score)
        self.assertEqual(assisted.findings, local.findings)
        self.assertEqual(assisted.guidance_status, "Groq-assisted guidance")
        self.assertNotEqual(assisted.action, local.action)
        self.assertNotIn("quickstep.example", repr(choose.call_args))

    def test_invalid_groq_choice_falls_back(self):
        offer = SAMPLES["Upfront fee"]
        local = analyze_offer(offer)
        report = analyze_offer(offer, choose_action=lambda _: "invented some verification")
        self.assertEqual(report.action, local.action)
        self.assertEqual(report.guidance_status, "Local guidance · Groq unavailable")


if __name__ == "__main__":
    unittest.main()
