/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/njrat-2026/rules/njrat.yar
   Canonical analysis, evidence and validation notes live there.
*/

/*
   njRAT (0.7d) 2026 campaign — PE detection rules
   Built from static analysis of sample f9e7d9c511a4c8677973ed88cbc13ad9aac791e6aec66689be1ea5dc8520cb65
   (MalwareBazaar, first seen 2026-12-08, signature "njrat")
   Author: bxzong789-dot
   Date: 2026-12-08
*/

rule Backdoor_njRAT_2026_Core
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/njrat-2026"
        description = "njRAT 0.7d stub: default mutex, base64 C2 config block, wipbet594 campaign"
        author      = "bxzong789-dot"
        date        = "2026-12-08"
        source      = "https://bazaar.abuse.ch/sample/f9e7d9c511a4c8677973ed88cbc13ad9aac791e6aec66689be1ea5dc8520cb65/"
        hash        = "f9e7d9c511a4c8677973ed88cbc13ad9aac791e6aec66689be1ea5dc8520cb65"
        family      = "njRAT"
        confidence  = "high"

    strings:
        $mutex   = { 4E 00 59 00 41 00 4E 00 20 00 43 00 41 00 54 00 }        // "NYAN CAT" UTF-16
        $ver     = "0.7d" ascii wide
        $c2_tld  = { 77 00 69 00 70 00 62 00 65 00 74 00 35 00 39 00 34 00 }  // "wipbet594" UTF-16
        $stub    = { 53 00 74 00 75 00 62 00 2E 00 65 00 78 00 65 00 }        // "Stub.exe" UTF-16

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        ($mutex or $ver) and $c2_tld and $stub
}

rule Backdoor_njRAT_Stub_Config_Strings
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/njrat-2026"
        description = "Generic njRAT stub command strings; family-level triage, not campaign-specific"
        author      = "bxzong789-dot"
        date        = "2026-12-08"
        source      = "https://bazaar.abuse.ch/sample/f9e7d9c511a4c8677973ed88cbc13ad9aac791e6aec66689be1ea5dc8520cb65/"
        family      = "njRAT"
        confidence  = "medium"

    strings:
        $u1 = "GetValueFromRegistry" ascii wide
        $u2 = "SaveValueOnRegistry" ascii wide
        $u3 = "DeleteValueFromRegistry" ascii wide
        $u4 = "Execute ERROR" ascii wide
        $u5 = "Updating To " ascii wide
        $selfdel = { 63 00 6D 00 64 00 2E 00 65 00 78 00 65 00 20 00 2F 00 43 00 } // "cmd.exe /C" UTF-16

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and 3 of them
}
