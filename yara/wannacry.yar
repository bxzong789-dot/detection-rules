/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/wannacry-2017/rules/wannacry.yar
   Canonical analysis, evidence and validation notes live there.
*/

/*
   WannaCry / WanaCrypt0r 2.0 - PE detection rules
   Built from static analysis of sample ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa
   Author: bxzong789-dot
   Date: 2026-12-07
   TLP: CLEAR
*/

rule Ransom_WannaCry_Core_Markers
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/wannacry-2017"
        description = "WannaCry PE payload: key identifier plus encrypted-file header"
        author      = "bxzong789-dot"
        date        = "2026-12-07"
        source      = "https://github.com/ytisf/theZoo/tree/master/malware/Binaries/Ransomware.WannaCry"
        hash        = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        family      = "WannaCry"
        confidence  = "high"

    strings:
        $key_id   = "WNcry@2ol7" ascii wide
        $file_hdr = "WANACRY!" ascii wide
        $svc      = "tasksche.exe" ascii wide
        $acl      = "icacls . /grant Everyone:F /T /C /Q" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        (
            ($key_id and $file_hdr) or
            ($key_id and $svc)     or
            ($file_hdr and $acl)
        )
}

rule Ransom_WannaCry_Resource_Bundle
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/wannacry-2017"
        description = "WannaCry dropper: multi-language .wnry resource bundle and companion executables"
        author      = "bxzong789-dot"
        date        = "2026-12-07"
        source      = "https://github.com/ytisf/theZoo/tree/master/malware/Binaries/Ransomware.WannaCry"
        family      = "WannaCry"
        confidence  = "medium"
        false_positives = "Other WanaCrypt0r builds; verify .rsrc entropy > 7.5"

    strings:
        $wnry_en = "msg/m_english.wnry" ascii wide
        $wnry_t  = "t.wnry" ascii wide
        $wnry_b  = "b.wnry" ascii wide
        $wnry_c  = "c.wnry" ascii wide
        $taskdl  = "taskdl.exe" ascii wide
        $taskse  = "taskse.exe" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        3 of them
}
