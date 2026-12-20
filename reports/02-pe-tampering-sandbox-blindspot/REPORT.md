# Case Study 02: PE Binary Tampering & CAPEv2 Sandbox Blind-Spot Differential Study

- **Author:** Bui Phi Hung (`BuiPhiHung_AlbusPotter`)
- **Analysis Classification:** Sandbox Methodology, Static PE Forensics & False-Positive Triage
- **Target Sample:** `nhom1.exe` — Tampered Windows 11 `cmd.exe` PE32+ (`340,480` bytes; SHA-256 `7864a71bf8b166a932eea59ac356ae946aa37947179904fe7eefd9f7bbfeb1e0`)
- **Archived Raw Telemetry:** [`telemetry/pe-tampering-capev2/`](../../telemetry/pe-tampering-capev2/) (`task4_run1_report.json`, `task6_run2_report.json`, `run2_inetsim_dns.log`, `pe_deep_inspect.txt`, `r2_entrypoint.txt`, `r2_fothk_check.txt`)
- **Reproducible CLI Analyzer:** [`tools/cape_diff_analyzer.py`](../../tools/cape_diff_analyzer.py)
- **Related Defense Packs:** [YARA Pack](../../detections/yara/pe_tampering_cmd_overlay.yar) · [STIX 2.1 Bundle](../../ioc/stix2/stix-bundle.json) · [ATT&CK Navigator Layer](../../ioc/attack-navigator/layer.json)

> **Safety Notice:** No live binary or `.pcap` file is stored in this repository. All findings below are fully reproducible from the sanitized CAPEv2 JSON reports, DNS logs, PE header inspection dumps, and `radare2` disassemblies archived under [`telemetry/pe-tampering-capev2/`](../../telemetry/pe-tampering-capev2/).

---

## 1. Executive Summary

Automated malware sandboxes routinely summarize binary risk using a single dynamic score (`malscore`). This controlled differential study demonstrates a concrete **dynamic sandbox blind spot** and two recurring **analyst triage traps** using an empirical CAPEv2 + KVM + INetSim experiment on a structurally tampered Windows 11 `cmd.exe` binary (`340,480` bytes, SHA-256 `7864a71bf8b166a932eea59ac356ae946aa37947179904fe7eefd9f7bbfeb1e0`).

Across two controlled CAPEv2 dynamic runs — **Run 1 (Task #4, isolated `route=none`, `188 s`)** and **Run 2 (Task #6, local `INetSim` + DNS responder on `192.168.133.1`, `153 s`)** — CAPEv2 assigned an identical **`malscore 0.2 (Clean)`** with zero dropped files, zero registry writes, zero spawned child processes, and zero Suricata alerts. Yet static PE forensics proved **four unambiguous post-compilation binary tampering anomalies** that dynamic scoring missed completely:
1. **Broken PE Optional Header Checksum & Stripped Authenticode:** `reported_checksum = 0x00055223` vs. `actual_checksum = 0x0005f580`, with `digital_signers = []` (`aux_valid = false`, `"No signature found."`), while `VersionInfo` still claims `Microsoft Corporation / Windows Command Processor / Cmd.Exe (10.0.26100.8328)`.
2. **Anomalous Section Rename:** Section #2 (normal `.rdata` position) was renamed to **`.lab12`** (`RVA 0x3A000`, `RawSize 0xA000`, entropy `4.9213`).
3. **512-Byte Appended Overlay (`0x53000..0x53200`, entropy `3.8338`):** Contains `28` consecutive repetitions of the ASCII marker `PTIT_COMBINED_V12\n` plus an 8-byte tail `PTIT_COM`.
4. **Timestamp Skew & Disassembly Verification:** PE compile timestamp `2024-04-01 00:00:00 UTC` conflicts with PDB metadata (`cmd.pdb`, `2052-06-22`), while `radare2` disassembly of Entry Point `0x140027B30` and `fothk` (`0x140039010`) proves the executable code path remains unmodified MSVC CRT startup (`__security_init_cookie` -> `__scrt_common_main_seh`), explaining why no malicious runtime behavior fired.

Equally important for SOC rigor, differential analysis between Run 1 (`0` TCP flows) and Run 2 (`16` TCP flows, `6` DNS queries) proves that **100% of Run 2's network traffic originated from Windows 10 OS background services (`Microsoft-CryptoAPI/10.0` CRL/CTL and telemetry requests)** rather than the target binary (which imports `0` networking DLLs). Likewise, the sole CAPEv2 signature (`antidebug_setunhandledexceptionfilter`, severity `1`) is disproved as a standard **MSVC CRT false positive**.

![PE Tampering and CAPEv2 Sandbox Blind-Spot Differential Flow](assets/pe_tampering_differential_flow.svg)

---

## 2. Sample Identity & Static PE Integrity Audit

### 2.1 Cryptographic & Fuzzy Hashes

| Property | Verified Value (Source: `task4_run1_report.json` / `pe_deep_inspect.txt`) |
|---|---|
| Format / Architecture | `PE32+ executable (console) x86-64, for MS Windows` |
| File Size | `340,480` bytes (`0x53200`) |
| Overall Shannon Entropy | `5.9186` |
| `MD5` | `03788b2e47fc4772d8e5da39f3021adf` |
| `SHA-1` | `e7679e7c3a45314a7dbd37066e499b26f1c371e1` |
| `SHA-256` | `7864a71bf8b166a932eea59ac356ae946aa37947179904fe7eefd9f7bbfeb1e0` |
| `CRC32` | `CFEAB68A` |
| `ImpHash` | `b0f049c014592b156eb1fa857e99ceb9` |
| `ssdeep` | `6144:cQioTb0OZUDEIyi1CTwDw+r8jpDdCUKLNejm472OmV:cQioTIgUJyi1+wDw+ojp+NePN2` |
| `TLSH` | `T10074495EA3A918F6D4679178C943C235C6727C35532197DB22E0CE7B7E23AE97238B01` |
| PE Checksum | Reported **`0x00055223`** vs. Actual **`0x0005f580`** (**MISMATCH**) |
| Digital Signature | **Unsigned** (`digital_signers: []`, `guest_signers.aux_error_desc: "No signature found."`) |
| `VersionInfo` Claims | `CompanyName: Microsoft Corporation`, `FileDescription: Windows Command Processor`, `OriginalFilename: Cmd.Exe`, `FileVersion: 10.0.26100.8328` |
| Compile Timestamp / PDB | `2024-04-01 00:00:00 UTC` · `pdbpath: cmd.pdb` (anomalous PDB build date `2052-06-22`) |
| Imported DLL Count | `43` Windows API-set/core DLLs; **`0` networking DLLs** (`ws2_32`, `wininet`, `winhttp`, `dnsapi`, `iphlpapi` absent) |

![CAPEv2 Quick Overview Hashes and Signature Status](assets/cape_02_quick_overview_hashes.png)

### 2.2 PE Section Table (`pe_deep_inspect.txt`)

| # | Section | Virtual Address | Virtual Size | Raw Offset | Raw Size | Entropy | Characteristics | Forensic Assessment |
|---|---|---|---|---|---|---|---|---|
| 0 | `.text` | `0x00001000` | `0x00037e06` | `0x00001000` | `0x00038000` | `6.3031` | `0x60000020` (`RX`) | Normal x86-64 executable code (unpacked) |
| 1 | `fothk` | `0x00039000` | `0x00001000` | `0x00039000` | `0x00001000` | `0.0159` | `0x60000020` (`RX`) | Legitimate Windows hotpatch thunk section (verified via `radare2`) |
| 2 | **`.lab12`** | `0x0003a000` | `0x00009ba0` | `0x0003a000` | `0x0000a000` | `4.9213` | `0x40000040` (`R`) | **ANOMALOUS:** Standard `.rdata` section renamed to `.lab12` |
| 3 | `.data` | `0x00044000` | `0x0001c1c0` | `0x00044000` | `0x00001000` | `0.5540` | `0xc0000040` (`RW`) | Standard initialized data |
| 4 | `.pdata` | `0x00061000` | `0x00002334` | `0x00045000` | `0x00003000` | `4.3837` | `0x40000040` (`R`) | x64 exception unwinding table |
| 5 | `.didat` | `0x00064000` | `0x000000c0` | `0x00048000` | `0x00001000` | `0.2417` | `0xc0000040` (`RW`) | Delay-load import data |
| 6 | `.rsrc` | `0x00065000` | `0x000084f8` | `0x00049000` | `0x00009000` | `4.1217` | `0x40000040` (`R`) | VersionInfo & manifest resources |
| 7 | `.reloc` | `0x0006e000` | `0x00000240` | `0x00052000` | `0x00001000` | `1.1045` | `0x42000040` (`R`, discardable) | Base relocations (ends at `0x53000`) |
| — | **Overlay** | N/A | N/A | **`0x00053000`** | **`0x00000200` (512 B)** | **`3.8338`** | Appended EOF data | **ANOMALOUS:** `28x` `PTIT_COMBINED_V12\n` + `PTIT_COM` (invalidates Authenticode & checksum) |

![CAPEv2 Static PE Sections and Checksum Mismatch](assets/cape_04_static_pe_sections_checksum.png)

### 2.3 Low-Level Entry-Point & `fothk` Verification (`radare2`)

To test whether the tamperer redirected execution to injected shellcode or hijacked the `fothk` hotpatch section, both regions were disassembled directly (`telemetry/pe-tampering-capev2/r2_entrypoint.txt` and `r2_fothk_check.txt`):

```nasm
; Entry Point (RVA 0x27B30, ImageBase 0x140000000) — standard MSVC x64 CRT startup
0x140027b30  4883ec28        sub rsp, 0x28
0x140027b34  e8df050000      call 0x140028118    ; __security_init_cookie
0x140027b39  4883c428        add rsp, 0x28
0x140027b3d  e95efeffff      jmp 0x1400279a0     ; __scrt_common_main_seh

; fothk section (0x140039010) — standard Windows hotpatch indirect jump thunk
0x140039010  e9cbfaffff      jmp 0x140038ae0
0x140038ae0  ff251a2a0000    jmp qword [0x14003b500]
```

**Conclusion from disassembly:** No entry-point redirection, codecave jump, or shellcode exists in `.text` or `fothk`. The `4,096` non-zero bytes in `fothk` consist of standard `0xCC` (`int3`) alignment padding around the 5-byte `jmp 0x140038ae0` thunk.

---

## 3. Controlled CAPEv2 Differential Experiment (Run 1 vs. Run 2)

Both runs executed the exact same binary inside `celyrin/cape:kvm` hosting a Windows 10 Enterprise LTSC 2021 x64 guest (`192.168.133.100`) bridged to host `192.168.133.1`:

![CAPEv2 Dashboard Showing Task 4 and Task 6](assets/cape_01_dashboard_recent.png)

| Telemetry Dimension | Run 1 — Task #4 (`route=none`, Isolated) | Run 2 — Task #6 (`INetSim` + Local DNS) | Differential Interpretation |
|---|---|---|---|
| Start / End (UTC) | `2026-12-08 07:43:41` -> `07:46:49` (`188 s`) | `2026-12-08 08:27:16` -> `08:29:49` (`153 s`) | Controlled isolated vs. simulated-internet pair |
| CAPEv2 `malscore` / Status | **`0.2` (`Clean`)** | **`0.2` (`Clean`)** | Dynamic scoring completely misses all 4 static PE tampering anomalies |
| Process Tree | `nhom1.exe` (PID `3332`, PPID `4592`), `0` children | `nhom1.exe` (PID `3252`, PPID `2136`), `0` children | No sub-process spawning or injection |
| Monitored API Calls | `217` calls | `218` calls | Virtually identical benign `cmd.exe` initialization lifecycle |
| Files / Registry Writes | `14` files accessed (`0` write/delete), `20` keys (`12` read, `0` write) | `14` files accessed (`0` write/delete), `20` keys (`12` read, `0` write) | Standard `Command Processor` & `Nls\Sorting` registry reads only |
| Dropped Files / CAPE Payloads | `0` / `0` | `0` / `0` | No payload extraction triggered |
| PCAP Volume & TCP Flows | `55` frames (`5.6 KB`), **`0` TCP**, `28` UDP | `365` frames (`73 KB`), **`16` TCP**, `4` UDP | Simulated DNS/HTTP activates Windows OS background telemetry |
| Suricata IDS Alerts | `0` | `0` | Zero IDS matches in both runs |
| CAPEv2 Signatures | `1` (`antidebug_setunhandledexceptionfilter`, sev `1`, conf `40`) | `1` (`antidebug_setunhandledexceptionfilter`, sev `1`, conf `40`) | Single low-severity signature is a MSVC CRT false positive (Section 4.1) |

![CAPEv2 Behavior Process Tree](assets/cape_05_behavior_process_tree.png)

---

## 4. Triage Pitfalls Disproved by Evidence

### 4.1 Disproving the `SetUnhandledExceptionFilter` Anti-Debug False Positive

In both Run 1 (`cid: 9`, caller `0x7ff7489d7989`, `ExceptionFilter = 0x7ff7489d8460`) and Run 2 (`cid: 10`, caller `0x7ff60bac7989`, `ExceptionFilter = 0x7ff60bac8460`), CAPEv2 raised `antidebug_setunhandledexceptionfilter` (`severity: 1`, `confidence: 40`). Notice that despite ASLR base randomization, both runs exhibit identical low-16-bit RVAs (`...7989` calling `SetUnhandledExceptionFilter` with handler `...8460`), located directly inside the standard MSVC CRT startup sequence (`__scrt_common_main_seh` at `0x279a0`) immediately after entry point `0x27b30`. No exception-triggering anti-debug trap or timing check follows. Treating this signature as evidence of evasion without checking CRT caller offsets yields a textbook false positive.

![CAPEv2 Signature and Accessed Files](assets/cape_03_signature_and_accessed_files.png)

### 4.2 Filtering Windows OS Background Noise Under INetSim

A superficial glance at Run 2's `16` TCP flows (`73 KB` PCAP) could tempt an analyst to claim that INetSim "unlocked C2 traffic." Inspecting [`telemetry/pe-tampering-capev2/run2_inetsim_dns.log`](../../telemetry/pe-tampering-capev2/run2_inetsim_dns.log) alongside the PE import table disproves that hypothesis completely:

| Timestamp (UTC) | Source Port | Queried Domain (Defanged) | Simulated Answer | Attribution |
|---|---|---|---|---|
| `08:27:25.104` | `52800` | `fs[.]microsoft[.]com` | `192.168.133.1` | Windows OS / Microsoft background service |
| `08:27:25.360` | `55203` | `ctldl[.]windowsupdate[.]com` | `192.168.133.1` | Windows `Microsoft-CryptoAPI/10.0` root certificate CTL check (12 HTTP GETs) |
| `08:27:26.415` | `59000` | `settings-win[.]data[.]microsoft[.]com` | `192.168.133.1` | Windows OS diagnostic/settings telemetry |
| `08:27:34.097` | `61040` | `time[.]windows[.]com` | `192.168.133.1` | Windows NTP time sync (`UDP/123`) |
| `08:28:01.289` | `51283` | `msedge[.]api[.]cdp[.]microsoft[.]com` | `192.168.133.1` | Microsoft Edge background update/CDP |
| `08:28:11.427` | `61806` | `config[.]edge[.]skype[.]com` | `192.168.133.1` | Microsoft Edge / Windows background config |

Combined with the static proof that `nhom1.exe` imports **zero networking DLLs** (`ws2_32.dll`, `wininet.dll`, `winhttp.dll`, `dnsapi.dll`), **none** of the 16 TCP flows belong to the target binary.

![CAPEv2 Run 2 INetSim TCP Flows](assets/cape_06_network_inetsim_tcp_flows.png)

---

## 5. Closing the Sandbox Blind Spot: Automated Tooling & YARA Rules

### 5.1 Automated Differential Detection ([`tools/cape_diff_analyzer.py`](../../tools/cape_diff_analyzer.py))

Rather than relying on manual inspection of 350 KB JSON reports, [`tools/cape_diff_analyzer.py`](../../tools/cape_diff_analyzer.py) ingests paired CAPEv2 JSON reports plus optional INetSim DNS logs and automatically flags:
- `pe_checksum_mismatch` (`reported_checksum != actual_checksum`);
- `unsigned_microsoft_versioninfo` (`CompanyName` contains `Microsoft` while `digital_signers` is empty and `aux_valid` is `false`);
- `anomalous_section_names` (sections outside standard PE/MSVC/Windows hotpatch allowlists, e.g., `.lab12`);
- `pe_overlay_present` (`overlay.size > 0`);
- `sandbox_blind_spot_detected` (`max(malscore) < 1.0` AND `len(static_anomalies) >= 2`);
- `inetsim_noise_classification` (separates known Windows/Microsoft OS domains from unknown candidate C2 domains).

### 5.2 YARA Rules ([`detections/yara/pe_tampering_cmd_overlay.yar`](../../detections/yara/pe_tampering_cmd_overlay.yar))

Two YARA rules using the `pe` module close this blind spot statically:
1. **`PE_Tampered_CmdExe_Overlay_Checksum_Anomaly`**: High-precision rule matching the tampered `cmd.exe` artifact via PE header validation (`pe.is_pe`), checksum mismatch (`pe.checksum != pe.calculate_checksum()`), `.lab12` section name, and repeated overlay marker.
2. **`PE_Unsigned_Microsoft_VersionInfo_Checksum_Mismatch`**: Generalized blue-team hunting rule flagging **any** unsigned PE binary (`pe.number_of_signatures == 0`) that claims `Microsoft Corporation` in `VersionInfo` while carrying a broken PE checksum (`pe.checksum != 0 and pe.checksum != pe.calculate_checksum()`) and an appended overlay (`pe.overlay.size > 0`) — catching supply-chain binary trojanization, post-build overlay padding, and masquerading binaries even when dynamic sandboxes return `Clean`.

---

## 6. Reproducing This Study

```bash
python3 tools/cape_diff_analyzer.py \
  telemetry/pe-tampering-capev2/task4_run1_report.json \
  telemetry/pe-tampering-capev2/task6_run2_report.json \
  --dns-log telemetry/pe-tampering-capev2/run2_inetsim_dns.log \
  --format markdown
```

---

## 7. Acknowledgements

The author thanks **AGI (AI-assisted analytical tooling)** for supporting the refinement of the analytical direction to make this differential study clearer, better structured, and more rigorous, and for helping strengthen the author's practical methodology in PE forensics and sandbox false-positive triage.
