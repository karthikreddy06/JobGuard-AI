import json
import unittest
from unittest.mock import patch

import httpx

from jobguard.analysis import analyze_offer
from jobguard.samples import SAMPLES
from jobguard.verdict import GROQ_URL, choose_with_groq


class GroqTests(unittest.TestCase):
    @patch("jobguard.verdict.httpx.post")
    def test_api_contract(self, post):
        post.return_value = httpx.Response(
            200,
            request=httpx.Request("POST", GROQ_URL),
            json={"choices": [{"message": {"content": json.dumps({"action_id": "payment"})}}]},
        )
        self.assertEqual(choose_with_groq({"payment": "Pause before paying."}, "test-key"), "payment")
        args, kwargs = post.call_args
        self.assertEqual(args, (GROQ_URL,))
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-key")
        self.assertEqual(kwargs["json"]["response_format"], {"type": "json_object"})
        self.assertNotIn("tools", kwargs["json"])

    @patch("jobguard.verdict.httpx.post")
    def test_rate_limit_and_timeout_fall_back(self, post):
        for failure in (429, httpx.ReadTimeout("failed")):
            with self.subTest(failure=failure):
                if isinstance(failure, int):
                    post.side_effect = None
                    post.return_value = httpx.Response(failure, request=httpx.Request("POST", GROQ_URL))
                else:
                    post.side_effect = failure
                report = analyze_offer(
                    SAMPLES["Upfront fee"], choose_action=lambda options: choose_with_groq(options, "test-key"),
                )
                self.assertEqual(report.guidance_status, "Local guidance · Groq unavailable")
                self.assertEqual(report.score, analyze_offer(SAMPLES["Upfront fee"]).score)
