/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/solaris-loader-2026/rules/solaris_loader.yar
   Canonical analysis, evidence and validation notes live there.
*/

import "pe"

rule SolarisLoader_XorEncodedConfigStrings
{
    meta:
        reference = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/solaris-loader-2026"
        description = "SolarisLoader bot: protocol/persistence strings stored single-byte-XOR encoded (any non-zero key, ASCII or UTF-16LE). Strings are the task-result body, check-in body prefix, clipper registry value, the two scheduled-task names, the logon-script value and the watchdog mutex stem documented by Spamhaus for 1.x and present in the 3.2 build f713b645 (XOR 0x69, UTF-16LE)."
        author = "bxzong789-dot"
        date = "2026-12-08"
        family = "SolarisLoader"
        scope = "family"
        confidence = "medium"
        source = "https://www.spamhaus.com/resource-center/solaris-loader-a-new-malware-loader/"
        hash = "f713b64538a1fb2ac36d12200ad449ad798c5f751578063636474a5de73ccbe8"
        hash2 = "c2ef45750d754850b8f6d448899409379489c5c4380bcf83c4ab6f61c9e01215"
        validated = "3.2 (XOR 0x69) and 1.8.2 (XOR 0x50): 2/18 required corpus hits, 0/14 staging negatives"

    strings:
        $result   = "taskid=%u&uid=%s&status=%d&reason=%s" ascii wide xor(0x01-0xff)
        $checkin  = "uid=%s&user=%s&pc=%s&os=%s&ver=%s&ram=%u&adm=%d" ascii wide xor(0x01-0xff)
        $clp      = "ICtrlCLP" ascii wide xor(0x01-0xff)
        $task_hi  = "Windows Security Checks" ascii wide xor(0x01-0xff)
        $task_lo  = "Windows Update Assistant" ascii wide xor(0x01-0xff)
        $logon    = "UserInitMprLogonScript" ascii wide xor(0x01-0xff)
        $wd_mutex = "SystemTry" ascii wide xor(0x01-0xff)

    condition:
        uint16(0) == 0x5A4D
        and ($result or $checkin)
        and 4 of them
}

rule SolarisLoader_StonemillMasquerade_DecoyImports
{
    meta:
        reference = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/solaris-loader-2026"
        description = "Build-level: x64 PE whose version resource impersonates 'Stonemill Software LLC' / sessbrkr.exe and whose import table is a decoy (drive formatting, volume, GDI drawing and checksum APIs that the code never calls; real APIs are resolved by DJB2 hash). Seen on SolarisLoader 3.2 build f713b645. Expect it to miss rebuilt samples with a different masquerade."
        author = "bxzong789-dot"
        date = "2026-12-08"
        family = "SolarisLoader"
        scope = "build"
        confidence = "low"
        hash = "f713b64538a1fb2ac36d12200ad449ad798c5f751578063636474a5de73ccbe8"

    condition:
        uint16(0) == 0x5A4D
        and pe.machine == pe.MACHINE_AMD64
        and (
            pe.version_info["CompanyName"] == "Stonemill Software LLC"
            or pe.version_info["OriginalFilename"] == "sessbrkr.exe"
        )
        // decoy imports (never called by the code): at least 3 of 4
        and pe.imports("shell32.dll", "SHFormatDrive")
          + pe.imports("winmm.dll", "waveOutSetVolume")
          + pe.imports("gdi32.dll", "PlgBlt")
          + pe.imports("imagehlp.dll", "MapFileAndCheckSumW") >= 3
}
