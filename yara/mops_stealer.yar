/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/mops-stealer-2026/rules/mops_stealer.yar
   Canonical analysis, evidence and validation notes live there.
*/

/*
   MopsStealer (native x64, .strenc string encryption, RuntimeBroker masquerade) — PE detection rules
   Built from static analysis of sample fa294a9c80d8e5b9815fccef7519bfa579afbb1de286fdd3a0ef045825d9e3ed
   (MalwareBazaar, tags MopsStealer/stealer)
   Author: bxzong789-dot
   Date: 2026-12-11

   Every configuration string in this build is encrypted (two layers, see README), so these
   rules are built from structure and code, not from plaintext strings.
*/

import "pe"

rule MAL_MopsStealer_Strenc_Structure
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/mops-stealer-2026"
        description = "MopsStealer family candidate: x64 PE importing only KERNEL32, with a .strenc section and the compile-time string decoder (rotate by i%7+1, per-string TLS getters)"
        author      = "bxzong789-dot"
        date        = "2026-12-11"
        source      = "https://bazaar.abuse.ch/sample/fa294a9c80d8e5b9815fccef7519bfa579afbb1de286fdd3a0ef045825d9e3ed/"
        hash        = "fa294a9c80d8e5b9815fccef7519bfa579afbb1de286fdd3a0ef045825d9e3ed"
        family      = "MopsStealer"
        confidence  = "medium"
        scope       = "family candidate: independent of version info, C2 and keys; recall on other builds unmeasured (one build in corpus)"

    strings:
        // layer-2 char transform: rcx = i % 7 + 1 ... rcx = 8 - (i % 7 + 1); shl r9d, cl
        $rot = { B9 07 00 00 00 31 D2 48 F7 F1 48 83 C2 01 B9 08 00 00 00 48 29 D1 41 D3 E1 }
        // layer-2 getter: rcx = gs:[0x58] (TLS array); rax = [rcx+rax*8]; lea rdx,[rax+imm32]; lea rcx,[rip+ct]; call decoder
        $get = { 65 48 8B 0C 25 58 00 00 00 48 8B 04 C1 48 8D 90 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? E8 }

    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        pe.is_64bit() and
        pe.number_of_imports == 1 and pe.imports("KERNEL32.dll") and
        for any s in pe.sections : ( s.name == ".strenc" ) and
        $rot and #get > 50
}

rule MAL_MopsStealer_Build_fa294a9c
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/mops-stealer-2026"
        description = "MopsStealer build fa294a9c: RuntimeBroker version-info masquerade with msconfig's description as ProductName, plus this build's AES-128 string key (round key 1 table and folded round key 0)"
        author      = "bxzong789-dot"
        date        = "2026-12-11"
        source      = "https://bazaar.abuse.ch/sample/fa294a9c80d8e5b9815fccef7519bfa579afbb1de286fdd3a0ef045825d9e3ed/"
        hash        = "fa294a9c80d8e5b9815fccef7519bfa579afbb1de286fdd3a0ef045825d9e3ed"
        family      = "MopsStealer"
        confidence  = "high"
        scope       = "build (expected to miss a rebuild with new keys or new version info)"

    strings:
        // AES-128 round key 1 (first 16 bytes of the stored round-key table, .rdata)
        $rk1 = { 2D EF BA 85 30 E2 8B 16 DC AA C4 A5 30 6A 1D 9D }
        // round key 0 folded into code: xor sil,0x96 / xor r8b,0xDA / xor bl,0xBD
        $rk0 = { 40 80 F6 96 40 88 74 24 ?? 41 80 F0 DA 44 88 44 24 ?? 80 F3 BD }

    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        pe.version_info["OriginalFilename"] == "RuntimeBroker.exe" and
        pe.version_info["ProductName"] == "System Configuration Utility" and
        pe.version_info["FileVersion"] == "3.3.10489.620" and
        for any s in pe.sections : ( s.name == ".strenc" ) and
        any of ($rk*)
}

rule HUNT_RuntimeBroker_VersionInfo_Unsigned
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/mops-stealer-2026"
        description = "Masquerade hunt: version info claims RuntimeBroker but the PE carries no Authenticode signature (all 66 genuine RuntimeBroker.exe builds indexed by Winbindex are signed)"
        author      = "bxzong789-dot"
        date        = "2026-12-11"
        source      = "https://winbindex.m417z.com/?file=runtimebroker.exe"
        family      = "generic (masquerading, T1036.005)"
        confidence  = "medium"
        scope       = "hunting; not family-specific. Hits both MopsStealer and AtomStealer in this corpus. No genuine RuntimeBroker.exe was in the test corpus."

    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_signatures == 0 and
        (
            pe.version_info["OriginalFilename"] icontains "runtimebroker" or
            pe.version_info["InternalName"] icontains "runtimebroker" or
            pe.version_info["FileDescription"] icontains "runtimebroker" or
            pe.version_info["FileDescription"] icontains "runtime broker"
        )
}
