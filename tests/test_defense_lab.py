#!/usr/bin/env python3
"""End-to-end regression suite for CAPE Forensic Detection Lab."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import cape_diff_analyzer  # noqa: E402
import validate_defense_pack  # noqa: E402


class TestCapeDiffAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.telemetry_dir = REPO_ROOT / "telemetry" / "pe-tampering-capev2"
        self.run1 = self.telemetry_dir / "task4_run1_report.json"
        self.run2 = self.telemetry_dir / "task6_run2_report.json"
        self.dns_log = self.telemetry_dir / "run2_inetsim_dns.log"

    def test_real_cape_differential_telemetry(self) -> None:
        result = cape_diff_analyzer.run_differential_analysis(
            self.run1, self.run2, self.dns_log
        )
        static = result["static_pe"]
        self.assertEqual(
            static["sha256"],
            "7864a71bf8b166a932eea59ac356ae946aa37947179904fe7eefd9f7bbfeb1e0",
        )
        self.assertTrue(static["checksum_mismatch"])
        self.assertEqual(static["reported_checksum"], "0x00055223")
        self.assertEqual(static["actual_checksum"], "0x0005f580")
        self.assertFalse(static["is_signed"])
        self.assertTrue(static["unsigned_microsoft_claim"])
        self.assertEqual(static["anomalous_sections"], [".lab12"])
        self.assertEqual(static["overlay_size_bytes"], 512)
        self.assertEqual(static["overlay_offset"], "0x53000")
        self.assertEqual(static["imported_dll_count"], 43)
        self.assertEqual(static["network_dlls"], [])

        r1 = result["run1"]
        r2 = result["run2"]
        self.assertAlmostEqual(r1["malscore"], 0.2)
        self.assertAlmostEqual(r2["malscore"], 0.2)
        self.assertEqual(r1["total_api_calls"], 217)
        self.assertEqual(r2["total_api_calls"], 218)
        self.assertEqual(r1["tcp_flows"], 0)
        self.assertEqual(r2["tcp_flows"], 16)
        self.assertTrue(r1["crt_setunhandledexceptionfilter_fp_candidate"])
        self.assertTrue(r2["crt_setunhandledexceptionfilter_fp_candidate"])

        diff = result["differential"]
        self.assertTrue(diff["sandbox_blind_spot_detected"])
        self.assertEqual(
            diff["assessment"],
            "HIGH_CONFIDENCE_STATIC_TAMPERING_UNDER_CLEAN_MALSCORE",
        )

        dns = result["dns_noise_analysis"]
        self.assertIsNotNone(dns)
        self.assertEqual(dns["total_queries"], 6)
        self.assertEqual(len(dns["windows_background_domains"]), 6)
        self.assertEqual(dns["unknown_domains"], [])

        md = cape_diff_analyzer.render_markdown(result)
        self.assertIn("HIGH_CONFIDENCE_STATIC_TAMPERING_UNDER_CLEAN_MALSCORE", md)
        self.assertIn("ctldl[.]windowsupdate[.]com", md)

    def test_fail_closed_on_mismatched_or_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"target": "invalid"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                cape_diff_analyzer.run_differential_analysis(bad, self.run2)


class TestValidateDefensePack(unittest.TestCase):
    def test_live_repository_passes_all_available_gates(self) -> None:
        summary = validate_defense_pack.validate_repository(REPO_ROOT)
        self.assertEqual(summary["status"], "PASS", msg=json.dumps(summary, indent=2))
        self.assertEqual(summary["errors"], [])

    def test_validator_rejects_banned_binary_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(REPO_ROOT / "detections", root / "detections")
            shutil.copytree(REPO_ROOT / "ioc", root / "ioc")
            (root / "fake_sample.exe").write_bytes(b"MZ")
            summary = validate_defense_pack.validate_repository(root)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["gates"]["zero_malware_extensions"], "FAIL")

    def test_validator_rejects_vietnamese_and_opsec_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(REPO_ROOT / "detections", root / "detections")
            shutil.copytree(REPO_ROOT / "ioc", root / "ioc")
            synthetic_leak = "token " + "ghp" + "_synthetic12345 and " + chr(0x0111) + "ata"
            (root / "leak.md").write_text(synthetic_leak, encoding="utf-8")
            summary = validate_defense_pack.validate_repository(root)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["gates"]["opsec_and_english_only"], "FAIL")

    def test_validator_rejects_broken_markdown_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(REPO_ROOT / "detections", root / "detections")
            shutil.copytree(REPO_ROOT / "ioc", root / "ioc")
            (root / "broken.md").write_text("See [missing](does_not_exist.md)\n", encoding="utf-8")
            summary = validate_defense_pack.validate_repository(root)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["gates"]["markdown_links"], "FAIL")

    def test_yara_positive_synthetic_match_and_benign_zero_fp(self) -> None:
        try:
            import yara  # type: ignore
        except ImportError:
            self.skipTest("yara-python not installed in local environment; enforced in Ubuntu CI")

        yar_files = {
            p.stem: str(p) for p in sorted((REPO_ROOT / "detections" / "yara").glob("*.yar"))
        }
        compiled = yara.compile(filepaths=yar_files)

        # Harmless synthetic non-executable byte buffer exercising heuristic conditions only.
        synthetic_dropper = (
            b"<# ::\r\n@ec^ho off\r\n"
            b"FromBase64String Replace('*','') WriteAllText\r\n"
            + (b"A" * 1050000)
        )
        matches = [m.rule for m in compiled.match(data=synthetic_dropper)]
        self.assertIn("AsyncRAT_Batch_AutoIt_Dropper_Content_Heuristic", matches)
        self.assertNotIn("AsyncRAT_Batch_AutoIt_Dropper_Exact_SHA256", matches)

        benign_dir = REPO_ROOT / "tests" / "fixtures" / "benign"
        benign_files = sorted(p for p in benign_dir.rglob("*") if p.is_file())
        self.assertGreaterEqual(len(benign_files), 8)
        for bf in benign_files:
            self.assertEqual(
                compiled.match(str(bf)),
                [],
                msg=f"Unexpected YARA match on benign fixture {bf.name}",
            )


if __name__ == "__main__":
    unittest.main()
