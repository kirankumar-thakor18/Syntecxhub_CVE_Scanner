"""Unit tests for banner parsing, CVE matching, and report generation."""

from pathlib import Path
import tempfile
import unittest

from src.banner_grabber import ServiceObservation, parse_banner
from src.cve_lookup import lookup_local_cves
from src.reporter import build_report_payload, save_json_report, save_markdown_report
from src.scanner import parse_ports


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.db_path = Path(__file__).resolve().parent.parent / "data" / "known_cves.json"

    def test_parse_banner_apache_and_openssh(self) -> None:
        prod, ver = parse_banner("HTTP/1.1 200 OK | Server: Apache/2.4.49 (Unix)")
        self.assertEqual((prod, ver), ("apache", "2.4.49"))

        prod2, ver2 = parse_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
        self.assertEqual((prod2, ver2), ("openssh", "8.9p1"))

    def test_lookup_local_cves_match_and_miss(self) -> None:
        matches = lookup_local_cves("apache", "2.4.49", self.db_path)
        cve_ids = {m.cve_id for m in matches}
        self.assertIn("CVE-2021-41773", cve_ids)
        self.assertIn("CVE-2021-42013", cve_ids)

        no_matches = lookup_local_cves("apache", "99.99.99", self.db_path)
        self.assertEqual(no_matches, [])

    def test_parse_ports_ranges_and_dedup(self) -> None:
        ports = parse_ports("80, 22, 8002-8000, 80, 70000")
        self.assertEqual(ports, [22, 80, 8000, 8001, 8002])

    def test_report_outputs(self) -> None:
        obs = [
            ServiceObservation(
                host="127.0.0.1",
                port=80,
                state="open",
                banner="Server: Apache/2.4.49",
                product="apache",
                version="2.4.49",
            )
        ]
        matches = lookup_local_cves("apache", "2.4.49", self.db_path)
        payload = build_report_payload("127.0.0.1", obs, {80: matches})

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            md_path = Path(tmp) / "report.md"
            save_json_report(json_path, payload)
            save_markdown_report(md_path, payload)
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())
            self.assertIn("CVE-2021-41773", md_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()