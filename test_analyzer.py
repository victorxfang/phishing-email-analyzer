import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from analyzer import MAX_BYTES, analyze, render


EXAMPLES = Path(__file__).parent / "examples"


class AnalyzerTests(unittest.TestCase):
    def test_benign(self):
        report = analyze((EXAMPLES / "benign.eml").read_bytes())
        self.assertEqual((report["score"], report["verdict"]), (0, "low risk"))
        self.assertEqual({entry["method"] for entry in report["authentication"]},
                         {"spf", "dkim", "dmarc"})

    def test_suspicious_and_trust(self):
        data = (EXAMPLES / "suspicious.eml").read_bytes()
        report = analyze(data)
        self.assertEqual({entry["rule"] for entry in report["findings"]}, {
            "misleading_display_name", "reply_to_domain_mismatch", "return_path_domain_mismatch",
            "ip_address_url", "link_host_mismatch", "punycode_url", "urgency_language",
            "credential_language", "risky_attachment_extension", "double_attachment_extension",
        })
        self.assertEqual(report["score"], 19)
        self.assertFalse(any(row["trusted"] for row in report["authentication"]))
        self.assertEqual(report["attachments"][0]["sha256"], hashlib.sha256(b"hello\n").hexdigest())
        trusted = analyze(data, "mx.example.net")
        self.assertEqual((trusted["score"], trusted["verdict"]), (26, "high risk"))
        self.assertTrue(all(row["trusted"] for row in trusted["authentication"]))

    def test_authentication_comments_and_other_service(self):
        data = (b"Authentication-Results: outside.example.net; dmarc=fail\r\n"
                b"Authentication-Results: MX.example.net (outer (inner); dmarc=fail); spf=pass\r\n\r\n")
        report = analyze(data, "mx.example.net")
        self.assertEqual(report["score"], 0)
        self.assertEqual([row["trusted"] for row in report["authentication"]], [False, True])
        self.assertEqual([row["method"] for row in report["authentication"]], ["dmarc", "spf"])

    def test_shortener(self):
        report = analyze(b"\r\nhttps://bit.ly/unused https://bit.ly/another\r\n")
        self.assertEqual(report["score"], 1)
        self.assertEqual(report["findings"][0]["rule"], "shortened_url")

    def test_hostile_output(self):
        data = (b'Content-Disposition: attachment; filename="evil\x1b[31m'
                + chr(96).encode() * 3 + b'<img>.exe"\r\n\r\nharmless')
        report = analyze(data)
        self.assertEqual(len(report["attachments"]), 1)
        for output_format in ("text", "markdown", "json"):
            output = render(report, output_format)
            self.assertNotIn("\x1b", output)
            self.assertNotIn("<img>", output)
            self.assertEqual(output.count(chr(96)), 6 if output_format == "markdown" else 0)
        self.assertEqual(json.loads(render(report, "json")), report)

    def test_malformed_and_unknown_charset(self):
        malformed = analyze(b"From: broken: <\r\nContent-Type: multipart/mixed\r\n\r\nbroken")
        self.assertTrue(malformed["warnings"])
        unknown = analyze(b"Content-Type: text/plain; charset=unknown\r\n\r\nurgent")
        self.assertEqual(unknown["score"], 1)
        self.assertTrue(unknown["warnings"])

    def test_size_limit(self):
        with self.assertRaisesRegex(ValueError, "exceeds"):
            analyze(b"x" * (MAX_BYTES + 1))

    def test_cli(self):
        result = subprocess.run(
            [sys.executable, str(EXAMPLES.parent / "analyzer.py"),
             str(EXAMPLES / "benign.eml"), "--format", "json"], capture_output=True, check=True,
        )
        self.assertEqual(json.loads(result.stdout)["score"], 0)


if __name__ == "__main__":
    unittest.main()
