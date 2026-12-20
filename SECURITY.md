# Security Policy

## Scope
This repository contains defensive forensic reports, sanitized CAPEv2 JSON telemetry, detection rules (YARA, Sigma), threat-intelligence bundles (STIX 2.1, MITRE ATT&CK Navigator), and Python validation/analysis utilities. It does **not** host live malware binaries or network services.

## Reporting Issues
If you discover:
1. A security bug or unsafe parsing edge case in `tools/cape_diff_analyzer.py` or `tools/validate_defense_pack.py`;
2. Any accidental sensitive metadata, live artifact, or un-defanged indicator in any file or commit; or
3. A high-impact false positive or evasion gap in the YARA or Sigma detection packs,

please report it responsibly via **GitHub Security Advisories** on this repository (`https://github.com/Thien-y1502/cape-forensic-detection-lab/security/advisories/new`) or open a clear, reproducible issue for non-sensitive detection rule improvements.

## Response Commitment
- Valid OPSEC or parser security issues are prioritized for immediate remediation and verified through automated CI gates before release.
- Detection rule improvements should include minimal benign or synthetic test fixtures under `tests/fixtures/` so regressions are caught automatically.
