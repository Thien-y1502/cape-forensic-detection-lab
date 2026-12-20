import "hash"

rule AsyncRAT_Batch_AutoIt_Dropper_Exact_SHA256
{
    meta:
        description = "Exact SHA-256 match for the obfuscated Batch-to-PowerShell AsyncRAT/AutoIt dropper analyzed in Case Study 01"
        author = "Bui Phi Hung (BuiPhiHung_AlbusPotter)"
        date = "2026-12-20"
        reference = "https://github.com/Thien-y1502/cape-forensic-detection-lab"
        external_reference = "Amol Swami & Onkar Sonawane, Point Wild Threat Intelligence (2026-09-10)"
        tlp = "CLEAR"
        severity = "high"
        mitre_attack = "T1059.003, T1059.001, T1059.010, T1027.010, T1547.001, T1055"
        sha256 = "ae4144ff75a9b6371fd4d0ce0cce0e1d7be82f3c28eeea62ed5b9b0bea3450a6"

    condition:
        filesize == 2364752 and
        hash.sha256(0, filesize) == "ae4144ff75a9b6371fd4d0ce0cce0e1d7be82f3c28eeea62ed5b9b0bea3450a6"
}

rule AsyncRAT_Batch_AutoIt_Dropper_Content_Heuristic
{
    meta:
        description = "Detects large Batch/PowerShell polyglot droppers using <# :: header, caret obfuscation, Base64 junk stripping, and disk staging"
        author = "Bui Phi Hung (BuiPhiHung_AlbusPotter)"
        date = "2026-12-20"
        reference = "https://github.com/Thien-y1502/cape-forensic-detection-lab"
        tlp = "CLEAR"
        severity = "high"
        mitre_attack = "T1059.003, T1059.001, T1027.009, T1027.010, T1140"

    strings:
        $polyglot_header = { 3C 23 20 3A 3A 0D 0A 40 65 63 5E 68 6F 20 6F 66 66 }
        $ps_base64 = "FromBase64String" ascii nocase
        $ps_junk_strip = "Replace('*','')" ascii nocase
        $ps_write_text = "WriteAllText" ascii nocase

    condition:
        filesize > 1048576 and
        $polyglot_header at 0 and
        $ps_base64 and
        $ps_junk_strip and
        $ps_write_text
}
