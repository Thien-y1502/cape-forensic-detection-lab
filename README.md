# CAPE Forensic Detection Lab

[![Defense Pack CI](https://github.com/Thien-y1502/cape-forensic-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Thien-y1502/cape-forensic-detection-lab/actions/workflows/ci.yml)
[![Code License: MIT](https://img.shields.io/badge/Code%20%26%20Rules-MIT-blue.svg)](LICENSE)
[![Docs License: CC BY 4.0](https://img.shields.io/badge/Reports%20%26%20Data-CC%20BY%204.0-lightgrey.svg)](LICENSE-docs)
[![Zero Live Malware](https://img.shields.io/badge/Policy-Zero%20Live%20Malware-brightgreen.svg)](ETHICAL_USE.md)

An open-source **malware forensics, CAPEv2 sandbox methodology, and detection engineering laboratory** built to bridge static reverse engineering, isolated dynamic telemetry, and CI-verified blue-team artifacts (**YARA**, **Sigma**, **STIX 2.1**, **MITRE ATT&CK Navigator v4.5**).

Every claim in this repository follows strict **evidence-first DFIR discipline**: every hash, offset, PID, API call, entropy metric, and differential sandbox comparison is anchored in verifiable artifacts, while unobserved behaviors (such as unreachable C2 infrastructure or unexecuted persistence triggers) are explicitly separated from observed facts.

---

## Why This Project Exists

Automated dynamic sandboxes (such as CAPEv2) are indispensable for unpacking multi-stage memory-resident malware, yet relying on a sandbox verdict alone creates two operational failure modes for defenders:

1. **Multi-Stage Loader Blindness Without Memory Extraction:** Obfuscated script droppers (Batch -> PowerShell -> AutoIt -> SysWOW64 injection) hide the final RAT payload (`AsyncRAT`) across four file/memory layers, requiring correlated static deobfuscation, process-lineage tracking, and CAPE memory payload extraction.
2. **Dynamic Sandbox Blind Spots & False-Positive Noise:** Structurally tampered Windows system binaries (stripped Authenticode signature, broken PE checksum, renamed `.rdata` section, appended 512-byte overlay) can execute cleanly inside a sandbox (`malscore 0.2 — Clean`) while triggering misleading low-severity heuristics (`SetUnhandledExceptionFilter` from standard MSVC CRT) and background Windows OS network traffic (`Microsoft-CryptoAPI/10.0`) under INetSim.

This repository addresses both problems with two end-to-end forensic studies, reusable machine-readable detection packs, sanitized raw CAPEv2 JSON telemetry, and a zero-dependency Python differential analyzer verified continuously in GitHub Actions.

---

## Case Studies at a Glance

| # | Case Study | Target Family / Subject | Primary Sandbox Verdict | Static / Memory Forensic Finding | Key Artifacts |
|---|---|---|---|---|---|
| **01** | [AsyncRAT via AutoIT Five-Stage Loader](reports/01-asyncrat-autoit-multistage/REPORT.md) | `Right-click to open Invoice Details.bat` (`2,364,752 B`, SHA-256 `ae4144ff...3450a6`) | **Malicious** — 50 CAPE signatures (25 High, 16 Medium, 9 Low), memory-unpacked `AsyncRAT` | Batch caret/Base64/3x-XOR -> hidden PowerShell -> 4 staged artifacts (`%LOCALAPPDATA%\Temp\dykrvuc4x\` + Startup `h73la8.bat`) -> renamed AutoIt interpreter spawns `SysWOW64\charmap.exe` (PID 1752) -> unpacked `.NET` loader (`435,712 B`) & AsyncRAT DLL (`149,504 B`, `61056e4c...`) | [Report](reports/01-asyncrat-autoit-multistage/REPORT.md) · [Kill-Chain SVG](reports/01-asyncrat-autoit-multistage/assets/asyncrat_killchain.svg) · [YARA](detections/yara/asyncrat_batch_autoit_dropper.yar) · [Sigma (x3)](detections/sigma/) |
| **02** | [PE Binary Tampering & CAPEv2 Sandbox Blind-Spot Study](reports/02-pe-tampering-sandbox-blindspot/REPORT.md) | Tampered Windows 11 `cmd.exe` PE32+ (`340,480 B`, SHA-256 `7864a71b...eb1e0`) | **Clean (`malscore 0.2`)** across both isolated (`route=none`) and INetSim differential runs | **4 proven static tampering anomalies:** broken PE checksum (`0x00055223 != 0x0005F580`) + stripped Authenticode while claiming Microsoft `Cmd.Exe`, section #2 renamed to `.lab12`, 512-byte overlay at `0x53000`, timestamp/PDB skew; `radare2` confirms clean MSVC CRT entry (`0x140027B30`); disproves `SetUnhandledExceptionFilter` FP & Windows CryptoAPI INetSim noise | [Report](reports/02-pe-tampering-sandbox-blindspot/REPORT.md) · [Differential SVG](reports/02-pe-tampering-sandbox-blindspot/assets/pe_tampering_differential_flow.svg) · [YARA](detections/yara/pe_tampering_cmd_overlay.yar) · [Raw CAPEv2 Telemetry](telemetry/pe-tampering-capev2/) |

---

## Detection Engineering & Threat-Intel Pack

All detection rules and intelligence bundles are machine-readable and validated automatically by CI (`yara-python` compilation + benign false-positive sweep + `PyYAML` Sigma parsing + STIX 2.1 / ATT&CK Navigator schema verification):

| Format | Files | Coverage | Validation Gate |
|---|---|---|---|
| **YARA** | [`asyncrat_batch_autoit_dropper.yar`](detections/yara/asyncrat_batch_autoit_dropper.yar)<br>[`pe_tampering_cmd_overlay.yar`](detections/yara/pe_tampering_cmd_overlay.yar) | Exact SHA-256 & generalized Batch/PowerShell obfuscated dropper; tampered `cmd.exe` overlay/section anomaly & generic unsigned Microsoft-claimed PE checksum mismatch | Compiled with `yara-python`; 0% FP across `tests/fixtures/benign/` |
| **Sigma** | [`win_batch_to_hidden_powershell_temp_dropper.yml`](detections/sigma/win_batch_to_hidden_powershell_temp_dropper.yml)<br>[`win_powershell_startup_bat_persistence.yml`](detections/sigma/win_powershell_startup_bat_persistence.yml)<br>[`win_autoit_spawning_charmap_injection.yml`](detections/sigma/win_autoit_spawning_charmap_injection.yml) | Process creation (`cmd.exe -> powershell.exe -W H -F %TEMP%\*.ps1`), Startup folder `.bat` persistence, and Temp-directory AutoIt interpreter spawning `SysWOW64\charmap.exe` | Validated with `PyYAML` & Sigma field schema checks |
| **STIX 2.1** | [`ioc/stix2/stix-bundle.json`](ioc/stix2/stix-bundle.json) | OASIS STIX 2.1 bundle linking `malware` (AsyncRAT), `indicator` SHA-256 objects (explicitly labeling non-standalone dual-use AutoIt hash), `attack-pattern`, and `relationship` graph | Validated for STIX 2.1 spec compliance & referential integrity |
| **MITRE ATT&CK** | [`ioc/attack-navigator/layer.json`](ioc/attack-navigator/layer.json) | ATT&CK Navigator v4.5 Enterprise layer covering 11 observed AsyncRAT techniques + 2 PE tampering structural techniques (`T1036.005`, `T1070.006`) with evidence comments | Validated for Navigator v4.5 schema & technique ID format |
| **CSV IOCs** | [`ioc/iocs.csv`](ioc/iocs.csv) | Flat table separating malicious hashes, contextual dual-use hashes, PE structural artifacts, and defanged Windows OS background domains | Validated for defanging & required columns |

---

## Reproducible Tooling & Quickstart

All tools use the **Python 3 standard library** (no third-party dependencies required to run the differential analyzer; `yara-python` and `pyyaml` are optional locally and enforced in GitHub Actions CI).

### 1. Run Differential CAPEv2 Sandbox Analysis (Case Study 2 Raw Telemetry)

Compare Run 1 (Task #4, isolated `route=none`) against Run 2 (Task #6, local `INetSim` + DNS responder) directly from the archived sanitized CAPEv2 JSON reports:

```bash
python3 tools/cape_diff_analyzer.py \
  telemetry/pe-tampering-capev2/task4_run1_report.json \
  telemetry/pe-tampering-capev2/task6_run2_report.json \
  --dns-log telemetry/pe-tampering-capev2/run2_inetsim_dns.log \
  --format markdown
```

Key automated detections produced by `cape_diff_analyzer.py`:
- Flags **Sandbox Blind-Spot Condition (`HIGH_CONFIDENCE_STATIC_TAMPERING_UNDER_CLEAN_MALSCORE`)** when dynamic `malscore < 1.0` co-occurs with broken PE checksum (`0x00055223 != 0x0005f580`), stripped Authenticode on a Microsoft-claimed binary, non-standard section naming (`.lab12`), and appended PE overlay (`512 B` at `0x53000`).
- Audits `pe.imports` (`43` API-set DLLs, `0` networking DLLs) and compares Run 1 (`0` TCP, `217` API calls) vs. Run 2 (`16` TCP, `218` API calls) while separating all `6` observed DNS queries as **Windows OS background noise**.
- Flags `antidebug_setunhandledexceptionfilter` as a **likely MSVC CRT false positive** when invoked during early CRT initialization on an unmodified entry point without subsequent anti-analysis evasion.

### 2. Run the Full Defense-Pack Validator & Regression Tests

```bash
python3 tools/validate_defense_pack.py
python3 -m unittest discover -s tests -v
```

In CI (`.github/workflows/ci.yml`), the validator runs with strict flags `--require-yara --require-yaml` after installing `yara-python` and `pyyaml`, verifying real YARA rule compilation, positive synthetic pattern matching, `0%` false-positive rate on benign fixtures, Sigma YAML validity, STIX 2.1 referential integrity, ATT&CK Navigator compliance, link integrity, and OPSEC/zero-malware enforcement.

---

## Repository Layout

```text
cape-forensic-detection-lab/
├── README.md                                  # Project overview, methodology & quickstart
├── LICENSE                                    # MIT License (code, tools, YARA/Sigma rules)
├── LICENSE-docs                               # CC BY 4.0 License (reports, diagrams, IOC docs)
├── ETHICAL_USE.md                             # Defensive-only scope & zero-live-malware policy
├── SECURITY.md                                # Responsible disclosure & rule-reporting policy
├── CITATION.cff                               # Machine-readable academic/software citation
├── reports/
│   ├── 01-asyncrat-autoit-multistage/
│   │   ├── REPORT.md                          # Five-stage AsyncRAT via AutoIT DFIR report
│   │   └── assets/asyncrat_killchain.svg      # Pure-vector execution & memory-unpacking diagram
│   └── 02-pe-tampering-sandbox-blindspot/
│       ├── REPORT.md                          # PE tampering & CAPEv2 blind-spot differential study
│       └── assets/                            # Differential SVG + 6 verified CAPEv2 WebUI captures
├── detections/
│   ├── yara/                                  # Compiled & FP-tested YARA rule packs
│   └── sigma/                                 # SIEM/EDR behavioral Sigma rules
├── ioc/
│   ├── iocs.csv                               # Structured, defanged IOC & noise-filter ledger
│   ├── stix2/stix-bundle.json                 # OASIS STIX 2.1 threat-intelligence bundle
│   └── attack-navigator/layer.json            # MITRE ATT&CK Navigator v4.5 Enterprise layer
├── telemetry/
│   └── pe-tampering-capev2/                   # Sanitized CAPEv2 JSON reports, DNS & radare2 logs
├── tools/
│   ├── cape_diff_analyzer.py                  # Differential CAPEv2 JSON & PE blind-spot analyzer
│   └── validate_defense_pack.py               # Fail-closed OPSEC, zero-malware & rule validator
├── tests/
│   ├── test_defense_lab.py                    # End-to-end regression & positive/benign test suite
│   └── fixtures/benign/                       # Harmless benign corpus for YARA 0% FP testing
└── .github/workflows/ci.yml                   # Live Ubuntu CI (yara-python, PyYAML, unittest)
```

---

## Open Cyber-Defense Roadmap

Designed as an open public-good foundation for defensive security engineering and open-source security grant initiatives (e.g., open-source malware triage tooling, CAPEv2 community signatures, and reproducible blue-team benchmarks):

- **v1.0 (Current):** Dual end-to-end forensic case studies, CI-verified YARA/Sigma/STIX 2.1/ATT&CK packs, archived differential CAPEv2 JSON telemetry, and stdlib `cape_diff_analyzer.py`.
- **v1.1 (Planned):** Expand `cape_diff_analyzer.py` to export CAPEv2 community static-integrity signatures (`pe_tampering_unsigned_microsoft_checksum`) directly as upstream-ready Python signature modules, and add automated Windows OS background-noise allowlist calibration across Windows 10/11 builds.
- **v1.2 (Planned):** Broaden multi-stage script-to-memory-injection telemetry packs (MSI/LNK/AutoIt/ClickFix loaders) with paired benign enterprise corpora for continuous false-positive benchmarking.

---

## Companion Agentic Security Skills (Agensi.io)

This repository and all detection packs, reports, telemetry, and Python scripts remain **100% free and open-source** (`MIT` / `CC BY 4.0`). For practitioners using Claude Code, Codex CLI, or Cursor who want packaged, turn-key defensive agent workflows based on this methodology, the companion Agensi skill suite is live:

| Agensi Listing | Tier | Link |
|---|---|---|
| **DFIR Evidence-First Triage Core** | Free (`$0`) | <https://www.agensi.io/skills/dfir-evidence-first-triage-core> |
| **CAPEv2 Sandbox Blind-Spot & Detection Engineering Pro** | Pro (`$29`) | <https://www.agensi.io/skills/capev2-sandbox-blind-spot-detection-engineering-pro> |
| **Authorized Security Audit & 8-Gate Triage OS** | Pro (`$39`) | <https://www.agensi.io/skills/authorized-security-audit-8-gate-triage-os> |

---

## Author & Acknowledgements

- **Author & Maintainer:** Bui Phi Hung (`BuiPhiHung_AlbusPotter`) — [`phihungktsx@gmail.com`](mailto:phihungktsx@gmail.com) · [ORCID: 0009-0002-0292-1017](https://orcid.org/0009-0002-0292-1017)
- **External Threat-Intelligence Reference:** Case Study 1 cross-references campaign IOCs published by Amol Swami and Onkar Sonawane, *"AsyncRAT Delivered via AutoIT: Full Chain Analysis"*, Point Wild Threat Intelligence (September 10, 2026).
- **Acknowledgements:** The author expresses sincere gratitude to **Google Antigravity** for helping refine the analytical direction to make this work clearer and more rigorous, and for helping further shape and strengthen the author's knowledge in malware analysis.
