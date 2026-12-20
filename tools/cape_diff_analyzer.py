#!/usr/bin/env python3
"""Differential CAPEv2 JSON & PE Sandbox Blind-Spot Analyzer.

Compares two controlled CAPEv2 dynamic analysis reports (e.g., isolated route=none
vs. simulated INetSim networking) alongside optional DNS responder logs to:
  1. Audit static PE integrity (checksum mismatch, stripped Authenticode on
     Microsoft-claimed binaries, non-standard section names, EOF overlays, and
     imported networking DLLs).
  2. Flag dynamic sandbox blind spots where malscore < 1.0 despite strong
     static tampering indicators.
  3. Separate Windows OS background noise from candidate C2 domains.
  4. Identify early-CRT SetUnhandledExceptionFilter false-positive candidates.

Uses only the Python 3 standard library. Fails fast on malformed telemetry.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

STANDARD_PE_SECTIONS = frozenset(
    {
        ".text",
        ".rdata",
        ".data",
        ".pdata",
        ".xdata",
        ".idata",
        ".didat",
        ".edata",
        ".rsrc",
        ".reloc",
        ".bss",
        ".tls",
        ".gfids",
        ".giats",
        ".gljmp",
        ".00cfg",
        ".mrdata",
        "fothk",
        "PAGE",
        "INIT",
    }
)

NETWORK_DLL_MARKERS = (
    "ws2_32",
    "wsock32",
    "wininet",
    "winhttp",
    "dnsapi",
    "iphlpapi",
    "urlmon",
    "rasapi32",
    "netapi32",
)

KNOWN_WINDOWS_BACKGROUND_SUFFIXES = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "skype.com",
    "digicert.com",
    "verisign.com",
)

DNS_LINE_RE = re.compile(
    r"\[(?P<timestamp>[^\]]+)\]\s+(?P<src>\S+)\s+QTYPE=(?P<qtype>\d+)\s+"
    r"(?P<domain>[A-Za-z0-9.-]+)\s+->\s+(?P<answer>\S+)"
)


def _require_mapping(obj: Any, label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError(f"Expected JSON object for '{label}', got {type(obj).__name__}")
    return obj


def _parse_int_hex(value: Any, label: str) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        return int(value.strip(), 0)
    raise ValueError(f"Missing or non-numeric integer field '{label}': {value!r}")


def _extract_imported_dlls(pe: dict[str, Any]) -> list[str]:
    imports = pe.get("imports")
    if imports is None:
        return []
    if isinstance(imports, dict):
        return sorted(str(k) for k in imports.keys())
    if isinstance(imports, list):
        dlls: list[str] = []
        for entry in imports:
            if isinstance(entry, dict) and entry.get("dll"):
                dlls.append(str(entry["dll"]))
            elif isinstance(entry, str):
                dlls.append(entry)
        return sorted(set(dlls))
    raise ValueError(f"Unsupported pe.imports schema: {type(imports).__name__}")


def _extract_versioninfo(pe: dict[str, Any]) -> dict[str, str]:
    raw = pe.get("versioninfo") or []
    result: dict[str, str] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and "name" in item and "value" in item:
                result[str(item["name"])] = str(item["value"])
    elif isinstance(raw, dict):
        for k, v in raw.items():
            result[str(k)] = str(v)
    return result


def analyze_static_pe(report: dict[str, Any]) -> dict[str, Any]:
    target = _require_mapping(report.get("target"), "target")
    tfile = _require_mapping(target.get("file"), "target.file")
    pe = _require_mapping(tfile.get("pe"), "target.file.pe")

    reported_cs = _parse_int_hex(pe.get("reported_checksum"), "pe.reported_checksum")
    actual_cs = _parse_int_hex(pe.get("actual_checksum"), "pe.actual_checksum")
    checksum_mismatch = reported_cs != 0 and reported_cs != actual_cs

    digital_signers = pe.get("digital_signers")
    if not isinstance(digital_signers, list):
        raise ValueError("Missing or invalid target.file.pe.digital_signers list")
    guest_signers = pe.get("guest_signers") or {}
    aux_valid = bool(guest_signers.get("aux_valid", False)) if isinstance(guest_signers, dict) else False
    is_signed = len(digital_signers) > 0 or aux_valid

    versioninfo = _extract_versioninfo(pe)
    company = versioninfo.get("CompanyName", "")
    claims_microsoft = "microsoft" in company.lower()
    unsigned_microsoft_claim = claims_microsoft and not is_signed

    sections = pe.get("sections")
    if not isinstance(sections, list):
        raise ValueError("Missing or invalid target.file.pe.sections list")
    section_names = [str(s.get("name", "")) for s in sections if isinstance(s, dict)]
    anomalous_sections = [name for name in section_names if name and name not in STANDARD_PE_SECTIONS]

    overlay = pe.get("overlay")
    overlay_offset: int | None = None
    overlay_size = 0
    if isinstance(overlay, dict) and overlay.get("size") is not None:
        overlay_offset = _parse_int_hex(overlay.get("offset", 0), "pe.overlay.offset")
        overlay_size = _parse_int_hex(overlay.get("size", 0), "pe.overlay.size")

    imported_dlls = _extract_imported_dlls(pe)
    network_dlls = [
        dll for dll in imported_dlls if any(marker in dll.lower() for marker in NETWORK_DLL_MARKERS)
    ]

    anomalies: list[str] = []
    if checksum_mismatch:
        anomalies.append(
            f"pe_checksum_mismatch (reported=0x{reported_cs:08x}, actual=0x{actual_cs:08x})"
        )
    if unsigned_microsoft_claim:
        anomalies.append(
            f"unsigned_microsoft_versioninfo (CompanyName={company!r}, signed=False)"
        )
    if anomalous_sections:
        anomalies.append(f"anomalous_pe_sections ({', '.join(anomalous_sections)})")
    if overlay_size > 0:
        anomalies.append(f"pe_overlay_present (offset=0x{overlay_offset:x}, size={overlay_size} B)")

    return {
        "filename": str(tfile.get("name", "unknown")),
        "size_bytes": int(tfile["size"]),
        "sha256": str(tfile["sha256"]),
        "imphash": str(pe.get("imphash", "")),
        "compile_timestamp": str(pe.get("timestamp", "")),
        "pdbpath": str(pe.get("pdbpath", "")),
        "reported_checksum": f"0x{reported_cs:08x}",
        "actual_checksum": f"0x{actual_cs:08x}",
        "checksum_mismatch": checksum_mismatch,
        "is_signed": is_signed,
        "claims_microsoft": claims_microsoft,
        "unsigned_microsoft_claim": unsigned_microsoft_claim,
        "section_count": len(section_names),
        "section_names": section_names,
        "anomalous_sections": anomalous_sections,
        "overlay_offset": f"0x{overlay_offset:x}" if overlay_offset is not None else None,
        "overlay_size_bytes": overlay_size,
        "imported_dll_count": len(imported_dlls),
        "network_dlls": network_dlls,
        "anomalies": anomalies,
    }


def summarize_dynamic_run(report: dict[str, Any], label: str) -> dict[str, Any]:
    info = _require_mapping(report.get("info"), f"{label}.info")
    behavior = _require_mapping(report.get("behavior"), f"{label}.behavior")
    summary = _require_mapping(behavior.get("summary"), f"{label}.behavior.summary")
    network = _require_mapping(report.get("network"), f"{label}.network")
    signatures = report.get("signatures")
    if not isinstance(signatures, list):
        raise ValueError(f"Missing or invalid {label}.signatures list")

    processes = behavior.get("processes")
    if not isinstance(processes, list):
        raise ValueError(f"Missing or invalid {label}.behavior.processes list")

    total_api_calls = sum(
        len(p.get("calls", [])) for p in processes if isinstance(p, dict) and isinstance(p.get("calls"), list)
    )
    sig_names = [str(s.get("name", "")) for s in signatures if isinstance(s, dict)]

    crt_fp_candidate = False
    if sig_names == ["antidebug_setunhandledexceptionfilter"]:
        sig_data = signatures[0].get("data") or []
        if isinstance(sig_data, list) and len(sig_data) == 1 and isinstance(sig_data[0], dict):
            cid = sig_data[0].get("cid")
            if isinstance(cid, int) and cid <= 20 and len(processes) == 1:
                crt_fp_candidate = True

    dropped = report.get("dropped") or []
    cape_block = report.get("CAPE")
    cape_payloads = cape_block.get("payloads", []) if isinstance(cape_block, dict) else []

    return {
        "label": label,
        "task_id": info.get("id"),
        "duration_seconds": info.get("duration"),
        "started": info.get("started"),
        "ended": info.get("ended"),
        "malscore": float(report["malscore"]),
        "malstatus": str(report.get("malstatus", "Unknown")),
        "process_count": len(processes),
        "root_process_pid": processes[0].get("process_id") if processes else None,
        "total_api_calls": total_api_calls,
        "files_accessed": len(summary.get("files", [])),
        "files_written": len(summary.get("write_files", [])),
        "keys_accessed": len(summary.get("keys", [])),
        "keys_written": len(summary.get("write_keys", [])),
        "dropped_files": len(dropped) if isinstance(dropped, list) else 0,
        "cape_payloads": len(cape_payloads) if isinstance(cape_payloads, list) else 0,
        "tcp_flows": len(network.get("tcp", [])),
        "udp_flows": len(network.get("udp", [])),
        "dns_records_in_json": len(network.get("dns", [])),
        "http_requests_in_json": len(network.get("http", [])),
        "signatures": sig_names,
        "crt_setunhandledexceptionfilter_fp_candidate": crt_fp_candidate,
    }


def classify_dns_log(dns_log_path: Path) -> dict[str, Any]:
    lines = dns_log_path.read_text(encoding="utf-8").splitlines()
    observed: list[str] = []
    for line in lines:
        match = DNS_LINE_RE.search(line)
        if match:
            observed.append(match.group("domain").lower().rstrip("."))

    unique_domains = list(dict.fromkeys(observed))
    os_background: list[str] = []
    unknown_domains: list[str] = []
    for domain in unique_domains:
        if any(
            domain == suffix or domain.endswith("." + suffix)
            for suffix in KNOWN_WINDOWS_BACKGROUND_SUFFIXES
        ):
            os_background.append(domain)
        else:
            unknown_domains.append(domain)

    return {
        "total_queries": len(observed),
        "unique_domains": unique_domains,
        "windows_background_domains": os_background,
        "unknown_domains": unknown_domains,
    }


def defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def run_differential_analysis(
    run1_path: Path, run2_path: Path, dns_log_path: Path | None = None
) -> dict[str, Any]:
    report1 = _require_mapping(json.loads(run1_path.read_text(encoding="utf-8")), "run1")
    report2 = _require_mapping(json.loads(run2_path.read_text(encoding="utf-8")), "run2")

    static1 = analyze_static_pe(report1)
    static2 = analyze_static_pe(report2)
    if static1["sha256"] != static2["sha256"]:
        raise ValueError(
            f"Run 1 ({static1['sha256']}) and Run 2 ({static2['sha256']}) target different binaries"
        )

    dyn1 = summarize_dynamic_run(report1, "run1_isolated")
    dyn2 = summarize_dynamic_run(report2, "run2_simulated_network")
    dns_analysis = classify_dns_log(dns_log_path) if dns_log_path else None

    max_malscore = max(dyn1["malscore"], dyn2["malscore"])
    blind_spot = max_malscore < 1.0 and len(static1["anomalies"]) >= 2

    if blind_spot:
        assessment = "HIGH_CONFIDENCE_STATIC_TAMPERING_UNDER_CLEAN_MALSCORE"
    elif len(static1["anomalies"]) > 0:
        assessment = "STATIC_ANOMALIES_WITH_DYNAMIC_SIGNAL"
    elif max_malscore >= 1.0:
        assessment = "DYNAMIC_DETECTION_ONLY"
    else:
        assessment = "NO_ANOMALIES_DETECTED"

    return {
        "static_pe": static1,
        "run1": dyn1,
        "run2": dyn2,
        "differential": {
            "delta_api_calls": dyn2["total_api_calls"] - dyn1["total_api_calls"],
            "delta_tcp_flows": dyn2["tcp_flows"] - dyn1["tcp_flows"],
            "delta_udp_flows": dyn2["udp_flows"] - dyn1["udp_flows"],
            "delta_malscore": round(dyn2["malscore"] - dyn1["malscore"], 4),
            "sandbox_blind_spot_detected": blind_spot,
            "assessment": assessment,
        },
        "dns_noise_analysis": dns_analysis,
    }


def render_markdown(result: dict[str, Any]) -> str:
    st = result["static_pe"]
    r1 = result["run1"]
    r2 = result["run2"]
    diff = result["differential"]
    dns = result["dns_noise_analysis"]

    lines = [
        "# CAPEv2 Differential Analysis Report",
        "",
        f"- **Target Binary:** `{st['filename']}` (`{st['size_bytes']}` bytes)",
        f"- **SHA-256:** `{st['sha256']}`",
        f"- **Assessment:** `{diff['assessment']}`",
        f"- **Sandbox Blind-Spot Flag:** `{diff['sandbox_blind_spot_detected']}`",
        "",
        "## 1. Static PE Integrity Audit",
        "",
        f"- **PE Checksum:** Reported `{st['reported_checksum']}` vs. Actual `{st['actual_checksum']}` (Mismatch: `{st['checksum_mismatch']}`)",
        f"- **Authenticode Signature:** Signed=`{st['is_signed']}` | Claims Microsoft=`{st['claims_microsoft']}`",
        f"- **Anomalous Sections:** `{st['anomalous_sections']}` (total sections: `{st['section_count']}`)",
        f"- **Appended Overlay:** offset=`{st['overlay_offset']}`, size=`{st['overlay_size_bytes']}` bytes",
        f"- **Imported DLLs:** `{st['imported_dll_count']}` total, `{len(st['network_dlls'])}` networking DLLs",
        "",
        "### Detected Static Anomalies",
    ]
    for anomaly in st["anomalies"]:
        lines.append(f"- `{anomaly}`")

    lines.extend(
        [
            "",
            "## 2. Controlled Dynamic Run Comparison",
            "",
            "| Metric | Run 1 (Isolated) | Run 2 (Simulated Net) | Delta |",
            "|---|---:|---:|---:|",
            f"| Task ID | {r1['task_id']} | {r2['task_id']} | — |",
            f"| Duration (s) | {r1['duration_seconds']} | {r2['duration_seconds']} | — |",
            f"| CAPEv2 Malscore | {r1['malscore']} ({r1['malstatus']}) | {r2['malscore']} ({r2['malstatus']}) | {diff['delta_malscore']} |",
            f"| Monitored API Calls | {r1['total_api_calls']} | {r2['total_api_calls']} | {diff['delta_api_calls']:+d} |",
            f"| TCP Flows | {r1['tcp_flows']} | {r2['tcp_flows']} | {diff['delta_tcp_flows']:+d} |",
            f"| UDP Flows | {r1['udp_flows']} | {r2['udp_flows']} | {diff['delta_udp_flows']:+d} |",
            f"| Dropped Files / Write Keys | {r1['dropped_files']} / {r1['keys_written']} | {r2['dropped_files']} / {r2['keys_written']} | 0 / 0 |",
            f"| Early-CRT `SetUnhandledExceptionFilter` FP Candidate | `{r1['crt_setunhandledexceptionfilter_fp_candidate']}` | `{r2['crt_setunhandledexceptionfilter_fp_candidate']}` | — |",
        ]
    )

    if dns is not None:
        lines.extend(
            [
                "",
                "## 3. INetSim DNS Noise Classification",
                "",
                f"- **Total DNS Queries:** `{dns['total_queries']}` (`{len(dns['unique_domains'])}` unique)",
                f"- **Windows OS Background Domains:** `{len(dns['windows_background_domains'])}`",
                f"- **Unknown / Candidate C2 Domains:** `{len(dns['unknown_domains'])}`",
            ]
        )
        for domain in dns["windows_background_domains"]:
            lines.append(f"  - OS noise: `{defang_domain(domain)}`")
        for domain in dns["unknown_domains"]:
            lines.append(f"  - Candidate unknown: `{defang_domain(domain)}`")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Differential CAPEv2 JSON & PE Sandbox Blind-Spot Analyzer"
    )
    parser.add_argument("run1_json", type=Path, help="Path to isolated CAPEv2 report.json")
    parser.add_argument("run2_json", type=Path, help="Path to simulated-network CAPEv2 report.json")
    parser.add_argument("--dns-log", type=Path, default=None, help="Optional INetSim DNS responder log")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional output file path")
    args = parser.parse_args(argv)

    result = run_differential_analysis(args.run1_json, args.run2_json, args.dns_log)
    rendered = (
        json.dumps(result, indent=2) + "\n"
        if args.format == "json"
        else render_markdown(result)
    )

    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
