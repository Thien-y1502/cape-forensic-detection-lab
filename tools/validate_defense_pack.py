#!/usr/bin/env python3
"""Fail-Closed Defense Pack, OPSEC, and Zero-Malware Validator.

Validates the entire cape-forensic-detection-lab repository across six gates:
  1. Zero-Malware Extension Gate: blocks live executables, scripts, archives, and PCAPs.
  2. OPSEC & English-Only Gate: blocks personal/student/instructor PII, local host paths,
     and Vietnamese diacritics in all authored documentation, code, and rules.
  3. YARA Gate: structural check + live yara-python compilation and 0% false-positive sweep
     over tests/fixtures/benign/ when yara-python is installed (enforced via --require-yara).
  4. Sigma Gate: required Sigma field validation + live PyYAML parsing when installed
     (enforced via --require-yaml).
  5. Threat-Intel Schema Gate: validates OASIS STIX 2.1 bundle integrity, MITRE ATT&CK
     Navigator v4.5 layer format, CSV defanging, and well-formed SVG XML.
  6. Documentation Link Gate: verifies all relative Markdown links resolve to existing files.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

BANNED_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".hta",
        ".lnk",
        ".pcap",
        ".pcapng",
        ".dmp",
        ".bin",
        ".zip",
        ".7z",
        ".rar",
        ".pdf",
        ".docx",
        ".doc",
        ".pyc",
    }
)

OPSEC_FORBIDDEN_SUBSTRINGS = (
    "n23dcat",
    "d23cqat",
    "/home/albuspotter",
    "c:\\users\\bao",
    "trinh van quynh",
    "dang huynh",
    "tran cong bao",
    "nguyen anh khoa",
    "bug-bounty-opensource-audit",
    "ghp_",
    "sk-proj-",
    "aizas",
)

# Vietnamese-specific Unicode range plus distinctly Vietnamese Latin letters.
VIETNAMESE_CHAR_RE = re.compile(r"[\u0102\u0103\u0110\u0111\u01a0\u01a1\u01af\u01b0\u1ea0-\u1ef9]")

TEXT_EXTENSIONS = frozenset(
    {".md", ".py", ".yar", ".yml", ".yaml", ".json", ".csv", ".svg", ".txt", ".cff", ".ini", ".log", ".cfg"}
)

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
ATTACK_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
STIX_ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def iter_repo_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(repo_root.rglob("*")):
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.is_file():
            files.append(path)
    return files


def check_banned_extensions(repo_root: Path, files: list[Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        ext = path.suffix.lower()
        if ext in BANNED_EXTENSIONS:
            rel = path.relative_to(repo_root).as_posix()
            errors.append(f"Banned binary/script/capture extension '{ext}' found at {rel}")
    return errors


def check_opsec_and_language(repo_root: Path, files: list[Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        rel = path.relative_to(repo_root).as_posix()
        if path.suffix.lower() not in TEXT_EXTENSIONS and path.name not in {
            "LICENSE",
            "LICENSE-docs",
            ".gitignore",
        }:
            continue
        # Skip self-definition of OPSEC forbidden substring literals in this validator.
        if rel == "tools/validate_defense_pack.py":
            continue
        text = path.read_text(encoding="utf-8", errors="strict")
        lower = text.lower()
        for token in OPSEC_FORBIDDEN_SUBSTRINGS:
            if token in lower:
                errors.append(f"OPSEC forbidden token '{token}' found in {rel}")
        # Raw archived CAPEv2 telemetry is preserved unmodified except username sanitization;
        # authored docs/code/rules/IOCs must contain zero Vietnamese diacritics.
        if not rel.startswith("telemetry/"):
            match = VIETNAMESE_CHAR_RE.search(text)
            if match:
                errors.append(
                    f"Non-English Vietnamese character U+{ord(match.group(0)):04X} found in {rel}"
                )
    return errors


def check_yara_rules(
    repo_root: Path, require_yara: bool
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    yara_dir = repo_root / "detections" / "yara"
    yar_files = sorted(yara_dir.glob("*.yar"))
    if not yar_files:
        return ["No YARA files found under detections/yara/"], {"engine": "MISSING_RULES"}

    for yf in yar_files:
        content = yf.read_text(encoding="utf-8")
        if "rule " not in content or "condition:" not in content:
            errors.append(f"Malformed YARA rule structure in {yf.name}")
        if content.count("{") != content.count("}"):
            errors.append(f"Unbalanced braces in YARA file {yf.name}")

    try:
        import yara  # type: ignore
    except ImportError:
        if require_yara:
            errors.append("yara-python is required (--require-yara) but not installed")
        return errors, {
            "engine": "SYNTAX_ONLY_YARA_NOT_INSTALLED",
            "rules_checked": len(yar_files),
            "benign_fixtures_scanned": 0,
            "false_positives": None,
        }

    filepaths = {yf.stem: str(yf) for yf in yar_files}
    try:
        compiled = yara.compile(filepaths=filepaths)
    except Exception as exc:  # pragma: no cover - surfaced directly as CI error
        errors.append(f"yara-python compilation failed: {exc}")
        return errors, {"engine": "COMPILE_FAILED", "rules_checked": len(yar_files)}

    benign_dir = repo_root / "tests" / "fixtures" / "benign"
    benign_files = sorted(p for p in benign_dir.rglob("*") if p.is_file()) if benign_dir.exists() else []
    fp_count = 0
    for bf in benign_files:
        matches = compiled.match(str(bf))
        if matches:
            fp_count += len(matches)
            names = [m.rule for m in matches]
            errors.append(
                f"YARA false positive on benign fixture {bf.name}: {', '.join(names)}"
            )

    return errors, {
        "engine": "COMPILED_YARA_PYTHON",
        "rules_checked": len(yar_files),
        "benign_fixtures_scanned": len(benign_files),
        "false_positives": fp_count,
    }


def check_sigma_rules(
    repo_root: Path, require_yaml: bool
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    sigma_dir = repo_root / "detections" / "sigma"
    yml_files = sorted(sigma_dir.glob("*.yml"))
    if not yml_files:
        return ["No Sigma files found under detections/sigma/"], {"engine": "MISSING_RULES"}

    required_keys = ("title", "id", "status", "description", "author", "date", "logsource", "detection", "level")

    try:
        import yaml  # type: ignore
    except ImportError:
        if require_yaml:
            errors.append("PyYAML is required (--require-yaml) but not installed")
        for sf in yml_files:
            text = sf.read_text(encoding="utf-8")
            for key in required_keys:
                if not re.search(rf"^{key}:", text, flags=re.MULTILINE):
                    errors.append(f"Sigma rule {sf.name} missing top-level key '{key}'")
        return errors, {
            "engine": "STRUCTURE_ONLY_PYYAML_NOT_INSTALLED",
            "rules_checked": len(yml_files),
        }

    for sf in yml_files:
        try:
            doc = yaml.safe_load(sf.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid YAML in Sigma rule {sf.name}: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"Sigma rule {sf.name} did not parse into a mapping")
            continue
        for key in required_keys:
            if key not in doc or not doc[key]:
                errors.append(f"Sigma rule {sf.name} missing required field '{key}'")
        detection = doc.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            errors.append(f"Sigma rule {sf.name} missing detection.condition")

    return errors, {"engine": "PARSED_PYYAML", "rules_checked": len(yml_files)}


def check_stix_and_navigator_and_csv(repo_root: Path) -> list[str]:
    errors: list[str] = []

    # 1. STIX 2.1 bundle
    stix_path = repo_root / "ioc" / "stix2" / "stix-bundle.json"
    if not stix_path.exists():
        errors.append("Missing ioc/stix2/stix-bundle.json")
    else:
        bundle = json.loads(stix_path.read_text(encoding="utf-8"))
        if bundle.get("type") != "bundle" or not STIX_ID_RE.match(str(bundle.get("id", ""))):
            errors.append("Invalid STIX bundle root type or id")
        objects = bundle.get("objects")
        if not isinstance(objects, list) or not objects:
            errors.append("STIX bundle has empty or non-list objects")
        else:
            seen_ids: set[str] = set()
            for obj in objects:
                oid = str(obj.get("id", ""))
                if not STIX_ID_RE.match(oid):
                    errors.append(f"Invalid STIX object ID: {oid!r}")
                if obj.get("spec_version") != "2.1":
                    errors.append(f"STIX object {oid} missing spec_version 2.1")
                if oid in seen_ids:
                    errors.append(f"Duplicate STIX object ID: {oid}")
                seen_ids.add(oid)
                if obj.get("type") == "indicator":
                    pattern = str(obj.get("pattern", ""))
                    if not (pattern.startswith("[") and pattern.endswith("]")):
                        errors.append(f"STIX indicator {oid} has malformed pattern: {pattern!r}")
            for obj in objects:
                if obj.get("type") == "relationship":
                    for ref_key in ("source_ref", "target_ref"):
                        ref = str(obj.get(ref_key, ""))
                        if ref not in seen_ids:
                            errors.append(
                                f"STIX relationship {obj.get('id')} references missing {ref_key}={ref}"
                            )

    # 2. MITRE ATT&CK Navigator v4.5
    nav_path = repo_root / "ioc" / "attack-navigator" / "layer.json"
    if not nav_path.exists():
        errors.append("Missing ioc/attack-navigator/layer.json")
    else:
        layer = json.loads(nav_path.read_text(encoding="utf-8"))
        if layer.get("domain") != "enterprise-attack":
            errors.append("ATT&CK Navigator layer domain must be 'enterprise-attack'")
        versions = layer.get("versions") or {}
        if versions.get("layer") != "4.5":
            errors.append("ATT&CK Navigator layer version must be '4.5'")
        techniques = layer.get("techniques")
        if not isinstance(techniques, list) or len(techniques) < 11:
            errors.append("ATT&CK Navigator layer has fewer techniques than expected")
        else:
            for item in techniques:
                tid = str(item.get("techniqueID", ""))
                if not ATTACK_TECHNIQUE_RE.match(tid):
                    errors.append(f"Invalid ATT&CK technique ID in layer.json: {tid!r}")

    # 3. CSV IOCs (defanging check)
    csv_path = repo_root / "ioc" / "iocs.csv"
    if not csv_path.exists():
        errors.append("Missing ioc/iocs.csv")
    else:
        with csv_path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            required_cols = {
                "case_study",
                "indicator_type",
                "value",
                "sha256",
                "role",
                "confidence",
                "blocking_guidance",
                "source_reference",
            }
            if set(reader.fieldnames or []) != required_cols:
                errors.append(f"ioc/iocs.csv columns mismatch: {reader.fieldnames}")
            for row_idx, row in enumerate(reader, start=2):
                if "domain" in row["indicator_type"] and "[.]" not in row["value"]:
                    errors.append(f"ioc/iocs.csv row {row_idx} domain is not defanged: {row['value']}")
                if row["sha256"] and not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
                    errors.append(f"ioc/iocs.csv row {row_idx} invalid SHA-256: {row['sha256']}")

    # 4. SVG XML well-formedness
    for svg_path in sorted(repo_root.rglob("*.svg")):
        try:
            ET.parse(svg_path)
        except ET.ParseError as exc:
            rel = svg_path.relative_to(repo_root).as_posix()
            errors.append(f"Malformed SVG XML in {rel}: {exc}")

    return errors


def check_markdown_links(repo_root: Path, files: list[Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        if path.suffix.lower() != ".md":
            continue
        text = path.read_text(encoding="utf-8")
        for match in MD_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if (
                not target
                or target.startswith(("http://", "https://", "mailto:", "#"))
            ):
                continue
            target_no_anchor = target.split("#", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (path.parent / target_no_anchor).resolve()
            if not resolved.exists():
                rel = path.relative_to(repo_root).as_posix()
                errors.append(f"Broken local link in {rel}: {target}")
    return errors


def validate_repository(
    repo_root: Path, *, require_yara: bool = False, require_yaml: bool = False
) -> dict[str, Any]:
    files = iter_repo_files(repo_root)
    ext_errors = check_banned_extensions(repo_root, files)
    opsec_errors = check_opsec_and_language(repo_root, files)
    yara_errors, yara_status = check_yara_rules(repo_root, require_yara=require_yara)
    sigma_errors, sigma_status = check_sigma_rules(repo_root, require_yaml=require_yaml)
    intel_errors = check_stix_and_navigator_and_csv(repo_root)
    link_errors = check_markdown_links(repo_root, files)

    all_errors = (
        ext_errors + opsec_errors + yara_errors + sigma_errors + intel_errors + link_errors
    )
    return {
        "repo_root": str(repo_root),
        "files_scanned": len(files),
        "status": "PASS" if not all_errors else "FAIL",
        "gates": {
            "zero_malware_extensions": "PASS" if not ext_errors else "FAIL",
            "opsec_and_english_only": "PASS" if not opsec_errors else "FAIL",
            "yara": {"status": "PASS" if not yara_errors else "FAIL", **yara_status},
            "sigma": {"status": "PASS" if not sigma_errors else "FAIL", **sigma_status},
            "stix_navigator_csv_svg": "PASS" if not intel_errors else "FAIL",
            "markdown_links": "PASS" if not link_errors else "FAIL",
        },
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate CAPE Forensic Detection Lab repository")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to repository root",
    )
    parser.add_argument(
        "--require-yara",
        action="store_true",
        help="Fail if yara-python is not installed (enabled in CI)",
    )
    parser.add_argument(
        "--require-yaml",
        action="store_true",
        help="Fail if PyYAML is not installed (enabled in CI)",
    )
    args = parser.parse_args(argv)

    summary = validate_repository(
        args.repo_root.resolve(),
        require_yara=args.require_yara,
        require_yaml=args.require_yaml,
    )
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
