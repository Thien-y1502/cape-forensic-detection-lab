import "pe"

rule PE_Tampered_CmdExe_Overlay_Checksum_Anomaly
{
    meta:
        description = "Detects the structurally tampered Windows 11 cmd.exe PE32+ specimen featuring renamed .lab12 section, broken PE checksum, stripped Authenticode, and appended overlay marker"
        author = "Bui Phi Hung (BuiPhiHung_AlbusPotter)"
        date = "2026-12-20"
        reference = "https://github.com/Thien-y1502/cape-forensic-detection-lab"
        tlp = "CLEAR"
        severity = "medium"
        mitre_attack = "T1036.005, T1070.006"
        sha256 = "7864a71bf8b166a932eea59ac356ae946aa37947179904fe7eefd9f7bbfeb1e0"

    strings:
        $overlay_marker = "PTIT_COMBINED_V12" ascii

    condition:
        pe.is_pe and
        pe.checksum != 0 and
        pe.checksum != pe.calculate_checksum() and
        pe.number_of_signatures == 0 and
        pe.overlay.size > 0 and
        (
            for any i in (0..pe.number_of_sections - 1) : (
                pe.sections[i].name == ".lab12"
            )
        ) and
        $overlay_marker in (pe.overlay.offset..filesize)
}

rule PE_Unsigned_Microsoft_VersionInfo_Checksum_Mismatch
{
    meta:
        description = "Generic hunting rule for unsigned PE binaries claiming Microsoft Corporation in VersionInfo while exhibiting a broken Optional Header checksum and an appended EOF overlay"
        author = "Bui Phi Hung (BuiPhiHung_AlbusPotter)"
        date = "2026-12-20"
        reference = "https://github.com/Thien-y1502/cape-forensic-detection-lab"
        tlp = "CLEAR"
        severity = "medium"
        mitre_attack = "T1036.005"

    condition:
        pe.is_pe and
        pe.number_of_signatures == 0 and
        pe.checksum != 0 and
        pe.checksum != pe.calculate_checksum() and
        pe.overlay.size >= 64 and
        pe.version_info["CompanyName"] contains "Microsoft Corporation"
}
