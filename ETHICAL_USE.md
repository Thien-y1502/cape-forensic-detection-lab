# Ethical Use & Safe Handling Policy

This repository (`cape-forensic-detection-lab`) is an **exclusively defensive** open-source malware forensics, sandbox methodology, and detection engineering archive.

## 1. Zero Live Malware Policy
- **No live malware binaries, droppers, shellcode dumps, or raw packet captures** (`.exe`, `.dll`, `.bat` droppers, `.ps1`, `.pcap`) are stored or distributed anywhere in this repository or its git history.
- All indicators, hashes, offsets, disassembled entry-point instructions, and sanitized CAPEv2 JSON telemetry files are published solely to enable reproducible blue-team detection, false-positive triage, and academic security research.
- Automated CI checks (`tools/validate_defense_pack.py`) enforce a fail-closed extension allowlist so no executable or live sample can be merged accidentally.

## 2. Authorized Defensive Scope
All YARA rules, Sigma rules, STIX 2.1 bundles, ATT&CK Navigator layers, and differential telemetry parsers are intended strictly for:
- Incident response, threat hunting, and SOC detection engineering on systems the operator owns or is explicitly authorized to defend;
- Isolated, air-gapped or host-only sandbox research (e.g., CAPEv2 + KVM + INetSim) with no unauthorized outbound traffic;
- Open-source security education, peer review, and reproducible DFIR benchmarking.

## 3. Responsible Handling of Dual-Use Artifacts
- Case Study 1 observes a renamed legitimate AutoIt v3 interpreter (`SHA-256: bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1`) used to load a malicious script (`kojuyn.ini`). Defenders **must not** deploy standalone file-hash blocks on the AutoIt interpreter without process-tree and parent-path correlation, as doing so can break legitimate administrative automation.
- Case Study 2 documents how background Windows OS traffic (`ctldl[.]windowsupdate[.]com`, `fs[.]microsoft[.]com`, etc.) and MSVC CRT exception registration (`SetUnhandledExceptionFilter`) produce misleading signals in automated sandboxes. All network domains in documentation and CSV tables are defanged (`[.]`) to prevent accidental navigation.

## 4. Prohibited Uses
Using any material in this repository to build, distribute, evade detection for, or deploy unauthorized malware or conduct unauthorized intrusion testing is strictly outside the intended scope and is not condoned by the author.
