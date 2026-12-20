# Case Study 01: Multi-Stage AsyncRAT Delivery via Obfuscated Batch, PowerShell, and AutoIt Loader

- **Author:** Bui Phi Hung (`BuiPhiHung_AlbusPotter`)
- **Analysis Classification:** Defensive Malware Forensics & Detection Engineering
- **Target Sample:** `Right-click to open Invoice Details.bat` (`2,364,752` bytes; SHA-256 `ae4144ff75a9b6371fd4d0ce0cce0e1d7be82f3c28eeea62ed5b9b0bea3450a6`)
- **Identified Payload Family:** AsyncRAT (`.NET` DLL unpacked in `SysWOW64\charmap.exe`, SHA-256 `61056e4c274694ca2553e715c93dc2768def716de750598d99df79252bc4923d`)
- **Primary External Cross-Reference:** Amol Swami & Onkar Sonawane, *"AsyncRAT Delivered via AutoIT: Full Chain Analysis"*, Point Wild Threat Intelligence (September 10, 2026)
- **Related Defense Packs:** [YARA Pack](../../detections/yara/asyncrat_batch_autoit_dropper.yar) · [Sigma Pack (3 rules)](../../detections/sigma/) · [STIX 2.1 Bundle](../../ioc/stix2/stix-bundle.json) · [ATT&CK Navigator Layer](../../ioc/attack-navigator/layer.json)

> **Safety Notice:** No live malware sample, dropper script, or executable payload is distributed in this repository. All hashes, file offsets, behavioral traces, and rules are published strictly for defensive triage and detection engineering under [ETHICAL_USE.md](../../ETHICAL_USE.md).

---

## 1. Executive Summary

This report documents a five-stage Windows infection chain initiated by a social-engineering Batch dropper masquerading as an invoice (`Right-click to open Invoice Details.bat`, `2,364,752` bytes). Combining static byte-level deobfuscation in an isolated FLARE-VM workstation with automated dynamic execution and memory payload extraction in CAPEv2 (Ubuntu 24.04.5 LTS host, isolated KVM Windows 10 guest `192.168.77.10/24` with no default gateway), the investigation reconstructs every stage from initial Batch execution through hidden PowerShell decoding, temporary directory staging, Startup folder persistence, renamed AutoIt interpreter execution, and remote process injection into `C:\Windows\SysWOW64\charmap.exe` (PID `1752`).

Inside `charmap.exe`, CAPEv2 memory unpacking recovered three critical binary artifacts: an injected PE32 image (`527,872` bytes), an unpacked `.NET` EXE loader (`435,712` bytes, VA `0x0A320000`), and the final unpacked `.NET` DLL (`149,504` bytes, VA `0x0A5A0000`, SHA-256 `61056e4c274694ca2553e715c93dc2768def716de750598d99df79252bc4923d`). That final SHA-256 matches the `Veukuzmw.dll` AsyncRAT module documented independently by Point Wild (September 10, 2026).

Because dynamic execution ran in a network-isolated guest with zero internet egress, **no live Command-and-Control (C2) IP address, domain resolution, or data exfiltration was observed**. That boundary is explicitly preserved rather than extrapolated.

![AsyncRAT Five-Stage Execution and Memory-Unpacking Chain](assets/asyncrat_killchain.svg)

---

## 2. Lab Architecture & Evidence Boundaries

| Layer | Configuration | Purpose |
|---|---|---|
| **Static Analysis Workstation** | Windows 10 with FLARE-VM (`Detect It Easy v3.10`, `HxD`, `Notepad++`, `CyberChef`, PowerShell) | File typing, byte-frequency inspection, static Batch/PowerShell deobfuscation, YARA false-positive testing |
| **Dynamic Sandbox** | CAPEv2 on Ubuntu 24.04.5 LTS + KVM/QEMU Windows 10 guest (`192.168.77.10/24`, no Default Gateway) | API call logging, process-tree capture, file/registry monitoring, CAPE memory payload unpacking |

### Strict Evidence Boundary Separation

| Category | Verified Statements |
|---|---|
| **Directly Observed** | Initial dropper hashes and byte structure; static Batch/PowerShell decoding logic and offsets; complete process tree (`explorer.exe -> cmd.exe -> cmd.exe -> powershell.exe -> ogftogcyiblzjccmcbnw.exe -> charmap.exe`); all 4 staged files with handles, timestamps, and SHA-256 hashes; CAPE memory extraction of the 527,872 B injected PE, 435,712 B `.NET` loader, and 149,504 B AsyncRAT DLL; creation of registry key `HKCU\Software\3D1DE01D2A3FA0317C9D3FD2B1921A55`. |
| **Not Observed / Not Claimed** | Live C2 IP/domain resolution (`Hosts: 0`, `DNS: 0` in isolated sandbox; CAPE only logged 1 attempt to connect to a dead IP:Port); post-reboot execution of the Startup persistence batch script `h73la8.bat`; exact injection sub-variant (e.g., Process Hollowing vs. Process Doppelganging — classified conservatively under `T1055` based on `CREATE_SUSPENDED` + `CreateRemoteThread` CAPE telemetry); registry value data under `HKCU\Software\3D1DE01D2A3FA0317C9D3FD2B1921A55`. |

---

## 3. Sample Identity & Artifact Inventory

### 3.1 Initial Dropper Metadata

| Property | Verified Value |
|---|---|
| Original Lure Filename | `Right-click to open Invoice Details.bat` (sandbox archive name: `sample.bin` / `sample.bin.bat`) |
| File Size | `2,364,752` bytes (~`2.26 MiB`) |
| File Type (`Detect It Easy v3.10`) | `plain text [CRLF]`, `(Heur)Language: Batch [by extension]`, `NOEXEC` |
| `MD5` | `fbe64c12674d2c04df8bc78d5b830940` |
| `SHA-1` | `31e1650ec393da4b6b010a86b54204a9c69422fa` |
| `SHA-256` | `ae4144ff75a9b6371fd4d0ce0cce0e1d7be82f3c28eeea62ed5b9b0bea3450a6` |

### 3.2 Complete Multi-Stage Artifact Ledger

| Stage | Artifact / Path | Size (Bytes) | Type / Role | SHA-256 | Blocking Guidance |
|---|---|---|---|---|---|
| **Stage 1** | `Right-click to open Invoice Details.bat` | `2,364,752` | Obfuscated Batch/PowerShell polyglot dropper | `ae4144ff75a9b6371fd4d0ce0cce0e1d7be82f3c28eeea62ed5b9b0bea3450a6` | **Block** (high-confidence malicious dropper) |
| **Stage 2a** | `%LOCALAPPDATA%\Temp\dykrvuc4x\nloemfbihmhm` | `549,888` | Encrypted/encoded binary payload blob (handle `0xA70`) | `b1af0160b593c1883a0900cf0641fcafd536dabb3f44b8998c5861f5f339151d` | **Block** (malicious staged payload) |
| **Stage 2b** | `%LOCALAPPDATA%\Temp\dykrvuc4x\ogftogcyiblzjccmcbnw.exe` | `980,064` | PE32 GUI Intel 80386, CAPE YARA `AutoIT_Compiled` (handle `0xA58`, MD5 `279274f8a137bf31425a9c2c14444b66`, SHA-1 `6f7f971406854309d94139aa70bdc772308aff52`) | `bdd2b7236a110b04c288380ad56e8d7909411da93eed2921301206de0cb0dda1` | **Contextual Alert Only** — renamed legitimate AutoIt interpreter (do NOT hash-block standalone) |
| **Stage 2c** | `%LOCALAPPDATA%\Temp\dykrvuc4x\kojuyn.ini` | `14,606` | ASCII AutoIt loader script (`Func`, `Local`, `StringSplit`, `For`; handle `0xA74`) | `4affb923504ddf5fdd5f4a1185bf5259110bcf96cc3f0c740e7cf217bfb89a0c` | **Block** (malicious AutoIt loader script) |
| **Stage 2d** | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\h73la8.bat` | `134` | Startup persistence batch launcher (handle `0xA7C`) | `6bd1e03b7670a176bc841f30061b7cdb27749b030be77b56f3bb4518cc7bd688` | **Block / Remediate** (Startup persistence artifact) |
| **Stage 3/4** | Injected PE32 image in `charmap.exe` (PID `1752`) | `527,872` | CAPE memory dump (MD5 `7e7f1185a0f13d32d9cff53050828398`, SHA-1 `e65c71e38e74a350cc9bff133d9c27d64a592beb`) | `426ee8304753714fc2dbefb362cca3db03bf1b366746495cd6720b5fb8ec037d` | **Block / Hunt** (in-memory injected PE) |
| **Stage 4** | Unpacked `.NET` EXE Loader (`VA 0x0A320000`) | `435,712` | CAPE unpacked payload (MD5 `7dcd4abc85ff4b8288640c0f36c3f6ae`, SHA-1 `eb1747d3b3da64a70f8b773a66282042fe43689e`) | `ee92b4aedd5cb7a099e0522286f78bed6ce5b3dbbcaee83996c722261d5c11fe` | **Block / Hunt** (intermediate `.NET` loader) |
| **Stage 5** | Unpacked `.NET` DLL AsyncRAT (`VA 0x0A5A0000`) | `149,504` | CAPE unpacked payload — matches `Veukuzmw.dll` in Point Wild (MD5 `7804055b38733d4806196303df4ebef7`, SHA-1 `1ac03ffac61def022adec98599d8248548dedb12`) | `61056e4c274694ca2553e715c93dc2768def716de750598d99df79252bc4923d` | **Block / High-Severity Alert** (AsyncRAT core DLL) |

*(CAPEv2 extracted `9` memory payloads in total from the run, including a secondary `81,408`-byte `.NET` DLL and intermediate unpacked shellcode regions alongside the three primary PE payloads listed above.)*

---

## 4. Static Deobfuscation Analysis (Stage 1)

### 4.1 Polyglot Batch-to-PowerShell Wrapper

Inspecting the raw header at offset `0x00` reveals a 17-byte Batch/PowerShell comment polyglot signature:

```hex
00000000: 3C 23 20 3A 3A 0D 0A 40 65 63 5E 68 6F 20 6F 66 66  |<# ::..@ec^ho off|
```

In PowerShell, `<# ... #>` delimits a block comment, allowing the Batch header lines to execute cleanly under `cmd.exe` while remaining completely invisible when the same file is copied to a `.ps1` extension and passed to `powershell.exe`. The Batch stub applies four layered string-evasion techniques:
1. **Caret (`^`) escape insertion** across command keywords (e.g., `@ec^ho off`);
2. **Mixed-case `SET` environment variables** and **dummy `REM` comments**;
3. **`SET /a` arithmetic expressions** to compute obfuscated indices; and
4. **String concatenation** to reconstruct the copy-and-launch command invoking `powershell.exe` in hidden window mode.

### 4.2 Byte-Frequency Analysis & Embedded PowerShell Payload

Static byte-frequency profiling in `HxD` over the full `2,364,752`-byte file highlights extreme non-natural character spikes used as junk padding inside encoded blobs:
- `?` (`0x3F`): **`217,792` occurrences (`9.21%` of total file size)**;
- `*` (`0x2A`): **`81,465` occurrences (`3.44%` of total file size)**.

Inspecting the `129`-line embedded PowerShell script body confirms the exact decoding pipeline and key structural offsets:
- String reconstruction via `Concat` and junk removal via `Replace('*','')` (and `?` stripping across payload buffers);
- Base64 decoding via `[CONVERT]::FromBase64String(...)` observed at file offsets **`0xC7C19`**, **`0x23C387`**, and **`0x24119B`**;
- Three sequential **repeating-key XOR decryption loops** operating on the decoded byte arrays;
- File-system staging using `CreateDirectory`, `WriteAllBytes`, and `WriteAllText` (observed at offset **`0x2413F0`**);
- Execution readiness polling (`Test-Path`, `Start-Sleep -milliseconds 100`) followed by hidden process launch (`Start-Process ... -WindowStyle Hidden`);
- Startup folder lookup via `[Environment]::GetFolderPath(...)` to emit the `134`-byte persistence launcher `h73la8.bat`.

---

## 5. Dynamic CAPEv2 Behavioral Timeline & Memory Unpacking (Stages 2–5)

### 5.1 Chronological Execution Trace

| Timestamp (Sandbox UTC) | Process (PID) | Observed Action / API | Forensic Significance |
|---|---|---|---|
| `02:13:30 – 02:13:35` | `explorer.exe` (`3404`) -> `cmd.exe` (`5864`) -> `cmd.exe` (`5360`) | `CopyFileExW` duplicates the Batch dropper to `%TEMP%\xiyerij6osu.ps1`; launches hidden PowerShell | Activates the `<# ::` polyglot transition from Batch to PowerShell (`T1059.003` -> `T1059.001`) |
| `02:14:01.287` | `powershell.exe` (`5760`) | Executes `-nol -W H -nop -F "%TEMP%\xiyerij6osu.ps1"` and reads the staged `.ps1` file | Hidden window (`-W H`), no-logo, no-profile execution (`T1564.003`) |
| `02:14:16.896` | `powershell.exe` (`5760`) | `CreateDirectoryW` creates `%LOCALAPPDATA%\Temp\dykrvuc4x` | Establishes randomized temporary staging folder |
| `02:14:23.302 – 02:14:28.380` | `powershell.exe` (`5760`) | Writes `nloemfbihmhm` (`549,888 B`, handle `0xA70`), `ogftogcyiblzjccmcbnw.exe` (`980,064 B`, handle `0xA58`), `kojuyn.ini` (`14,606 B`, handle `0xA74`), and Startup `h73la8.bat` (`134 B`, handle `0xA7C`) | Decodes and stages AutoIt interpreter + script + binary payload + Startup persistence (`T1140`, `T1547.001`) |
| `02:14:29.021` | `powershell.exe` (`5760`) -> `ogftogcyiblzjccmcbnw.exe` (`5168`) | Spawns renamed AutoIt interpreter with `CREATE_SUSPENDED` passing `kojuyn.ini` as argument | Transitions from PowerShell to AutoIt execution (`T1059.010`) |
| `02:14:31.504 – 02:14:32.208` | `ogftogcyiblzjccmcbnw.exe` (`5168`) | Reads `kojuyn.ini` (`14,606 B`) and `nloemfbihmhm` (`549,888 B`) | AutoIt script loads encrypted next-stage payload into memory |
| `02:14:33.504` | `ogftogcyiblzjccmcbnw.exe` (`5168`) -> `C:\Windows\SysWOW64\charmap.exe` (`1752`) | Spawns `SysWOW64\charmap.exe` via `NtCreateUserProcess` and injects `527,872`-byte PE32 image | Remote process injection (`T1055`); CAPE fires `Code injection with CreateRemoteThread in a remote process` |
| `02:14:33+` | `charmap.exe` (`1752`) | Unpacks `.NET` EXE loader (`435,712 B` @ `0x0A320000`) and `.NET` AsyncRAT DLL (`149,504 B` @ `0x0A5A0000`) | Final AsyncRAT payload (`61056e4c...`, matching Point Wild `Veukuzmw.dll`) resident in `charmap.exe` |
| `02:15:00.453` | `charmap.exe` (`1752`) | `RegCreateKeyExW` (`REG_CREATED_NEW_KEY`) creates `HKCU\Software\3D1DE01D2A3FA0317C9D3FD2B1921A55` | Post-injection registry state marker (`T1112`; value payload not observed) |

### 5.2 Startup Persistence Mechanism

The `134`-byte batch file written to `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\h73la8.bat` executes the staged AutoIt interpreter directly with the `.ini` loader script upon interactive user logon:

```bat
start "" "%LOCALAPPDATA%\Temp\dykrvuc4x\ogftogcyiblzjccmcbnw.exe" "%LOCALAPPDATA%\Temp\dykrvuc4x\kojuyn.ini"
```

### 5.3 CAPEv2 Signature & Network Summary

- **CAPEv2 Signatures Triggered:** `50` total (`25` High, `16` Medium, `9` Low), including:
  - `Code injection with CreateRemoteThread in a remote process`
  - `Drops a binary and executes it`
  - `Installs itself for autorun at Windows startup`
  - `Attempts to connect to a dead IP:Port (1 unique times)`
- **Network Telemetry Boundary:** `Hosts: 0`, `DNS: 0`. No external C2 hostname or live beacon traffic was established inside the air-gapped KVM guest (`192.168.77.10/24`, no Default Gateway).

---

## 6. MITRE ATT&CK Mapping

All `11` techniques below are mapped directly to observed static or dynamic artifacts and encoded in [`ioc/attack-navigator/layer.json`](../../ioc/attack-navigator/layer.json):

| Tactic | Technique ID | Technique Name | Verified Evidence |
|---|---|---|---|
| Execution | `T1059.003` | Windows Command Shell | Initial `.bat` dropper executes via `cmd.exe` (PIDs `5864`, `5360`) and duplicates itself to `%TEMP%\xiyerij6osu.ps1` |
| Execution | `T1059.001` | PowerShell | `powershell.exe -nol -W H -nop -F "%TEMP%\xiyerij6osu.ps1"` (PID `5760`) decodes and writes 4 staged files |
| Execution | `T1059.010` | AutoHotKey & AutoIT | Renamed AutoIt interpreter `ogftogcyiblzjccmcbnw.exe` (PID `5168`) executes `kojuyn.ini` (`Func`/`StringSplit`/`For`) |
| Defense Evasion | `T1027.009` | Embedded Payloads | Three encoded payload blobs embedded directly inside the 2.26 MiB Batch/PowerShell file |
| Defense Evasion | `T1027.010` | Command Obfuscation | Caret (`^`) insertion, mixed-case `SET`, `REM` padding, `SET /a` arithmetic, and `217,792` `?` + `81,465` `*` junk characters |
| Defense Evasion | `T1027.013` | Encrypted/Encoded File | Base64 (`FromBase64String`) + three repeating-key XOR decoding loops yielding `nloemfbihmhm` |
| Defense Evasion | `T1140` | Deobfuscate/Decode Files or Information | In-memory PowerShell decoding and AutoIt runtime payload unpacking into `charmap.exe` |
| Defense Evasion | `T1564.003` | Hidden Window | PowerShell invoked with `-W H` and child process launched via `Start-Process ... -WindowStyle Hidden` |
| Defense Evasion / Privilege Escalation | `T1055` | Process Injection | PID `5168` spawns `C:\Windows\SysWOW64\charmap.exe` (PID `1752`) and injects `527,872`-byte PE32 image |
| Persistence | `T1547.001` | Registry Run Keys / Startup Folder | Drops `h73la8.bat` (`134 B`) into `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\` |
| Defense Evasion | `T1112` | Modify Registry | PID `1752` creates `HKCU\Software\3D1DE01D2A3FA0317C9D3FD2B1921A55` via `RegCreateKeyExW` |

---

## 7. Detection Engineering & Remediation

### 7.1 YARA Detection Strategy ([`detections/yara/asyncrat_batch_autoit_dropper.yar`](../../detections/yara/asyncrat_batch_autoit_dropper.yar))

Two complementary YARA rules are provided:
1. **`AsyncRAT_Batch_AutoIt_Dropper_Exact_SHA256`**: Deterministic indicator rule locking file size (`2,364,752` bytes) and `hash.sha256(0, filesize)` for zero-ambiguity incident response.
2. **`AsyncRAT_Batch_AutoIt_Dropper_Content_Heuristic`**: Resilient structural rule combining `filesize > 1048576`, the 17-byte `<# ::\r\n@ec^ho off` polyglot header at offset `0`, `FromBase64String`, junk-character stripping (`Replace('*','')`), and `WriteAllText`. In original FLARE-VM testing against `5` benign Batch/PowerShell/text controls, both rules achieved **100% True Positive (`1/1`) and 0% False Positive (`0/5`)**; this repository extends automated regression testing across an expanded benign corpus under [`tests/fixtures/benign/`](../../tests/fixtures/benign/) in GitHub Actions CI.

### 7.2 Behavioral Sigma Rules ([`detections/sigma/`](../../detections/sigma/))

Because file hashes mutate easily across campaigns, three behavior-centric Sigma rules target invariant choke points across the execution chain:
1. [`win_batch_to_hidden_powershell_temp_dropper.yml`](../../detections/sigma/win_batch_to_hidden_powershell_temp_dropper.yml) — detects `cmd.exe` spawning hidden `powershell.exe` (`-W H` / `-WindowStyle Hidden`) executing a `.ps1` file under `\Temp\`.
2. [`win_powershell_startup_bat_persistence.yml`](../../detections/sigma/win_powershell_startup_bat_persistence.yml) — detects `powershell.exe` creating a `.bat` file inside `\Start Menu\Programs\Startup\`.
3. [`win_autoit_spawning_charmap_injection.yml`](../../detections/sigma/win_autoit_spawning_charmap_injection.yml) — detects an executable running from `\AppData\Local\Temp\` (or carrying AutoIt file metadata) spawning `C:\Windows\SysWOW64\charmap.exe`.

### 7.3 Incident Response Remediation Checklist

1. Terminate running `charmap.exe` (SysWOW64) instances spawned by non-Explorer parents and any unsigned or renamed AutoIt interpreters executing from `%LOCALAPPDATA%\Temp\`.
2. Quarantine and remove `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\h73la8.bat`, `%TEMP%\xiyerij6osu.ps1`, and the staging directory `%LOCALAPPDATA%\Temp\dykrvuc4x\`.
3. Inspect and remove registry key `HKCU\Software\3D1DE01D2A3FA0317C9D3FD2B1921A55`.
4. Hunt EDR telemetry for outbound network attempts initiated by `SysWOW64\charmap.exe` across the fleet (since live C2 was unreachable in the isolated lab run, enterprise proxy/firewall logs are authoritative for post-compromise scoping).

---

## 8. References & Acknowledgements

- **Primary Threat-Intelligence Reference:** Amol Swami and Onkar Sonawane, *"AsyncRAT Delivered via AutoIT: Full Chain Analysis"*, Point Wild Threat Intelligence, September 10, 2026.
- **MITRE ATT&CK Enterprise Matrix:** [https://attack.mitre.org/](https://attack.mitre.org/)
- **CAPEv2 Sandbox Framework:** [https://github.com/kevoreilly/CAPEv2](https://github.com/kevoreilly/CAPEv2)
- **Acknowledgements:** The author thanks **AGI (AI-assisted analytical tooling)** for supporting the refinement of the analytical direction to make this investigation clearer and more rigorous, and for helping deepen the author's knowledge of malware forensics and detection engineering.
