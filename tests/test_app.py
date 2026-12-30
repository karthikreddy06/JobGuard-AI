from pathlib import Path
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "app.py"


class DashboardTests(unittest.TestCase):
    def test_sample_submission_and_reset(self):
        with patch.dict("os.environ", {"GROQ_API_KEY": ""}):
            app = AppTest.from_file(str(APP)).run()
            self.assertFalse(app.exception)
            self.assertTrue(app.checkbox[1].disabled)
            app.selectbox[0].select("Upfront fee").run()
            self.assertIn("refundable training fee", app.text_area[0].value)
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.session_state.report.verdict, "High concern")
            self.assertIn("Offer claims", [tab.label for tab in app.tabs])
            self.assertTrue(app.get("download_button"))
            app.selectbox[0].select("Routine interview").run()
            self.assertIsNone(app.session_state.report)
            app.button[0].click().run()
            self.assertEqual(app.session_state.report.verdict, "Verification incomplete")

    def test_blank_submit_explains_error(self):
        app = AppTest.from_file(str(APP)).run()
        app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertIn("Enter the job offer", app.error[0].value)
