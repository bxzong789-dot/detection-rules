/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/rust-clr-loader-2026/rules/rust_clr_loader_stub.yar
   Canonical analysis, evidence and validation notes live there.
*/

import "pe"

rule RustCLRLoaderStub_BatCloak_2026
{
    meta:
        reference = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/rust-clr-loader-2026"
        description = "Rust CLR-hosting loader stub (rustc 1.100.0 builder, scrubbed 'xxxxxxx-stub' crate paths): Defender exclusion via MSFT_MpPreference + CMSTPLUA elevation moniker + in-memory .NET (v2/v4) host. Builder/tooling-level, NOT payload-family-level: observed delivering WARDENStealer (x64) and AsyncRAT (x86)."
        author = "bxzong789-dot"
        date = "2026-12-08"
        confidence = "medium"
        scope = "loader-builder"
        reference_hash1 = "dff440071c08cdfcfa101e8b08737dccfa260b921a3ebee46cc9108f81aea6ca"
        reference_hash2 = "173fcaa6b84be7b3d3af1d963365844a64e9cd8b96d355ff53c104a965caeae5"

    strings:
        $rust      = "/rustc/" ascii
        $elev      = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
        $mp_wql    = "WQLSELECT * FROM MSFT_MpPreference" ascii
        $mp_id     = "MSFT_MpPreference.ComputerID=\"" ascii
        $mp_add    = "AddExclusionPath" wide
        $clr2      = "v2.0.50727" wide
        $clr4      = "v4.0.30319" wide
        $payview   = "PayloadView" wide
        $stubname  = "xxxxxxx_stub.exe" ascii
        $const     = "K1L2L0P0R0C0E0S3" ascii
        $lolbin1   = "\\System32\\mshta.exe" ascii
        $lolbin2   = "\\System32\\wscript.exe" ascii

    condition:
        uint16(0) == 0x5A4D
        and pe.imports("mscoree.dll", "CLRCreateInstance")
        and $rust
        and $clr2 and $clr4
        and 6 of ($elev, $mp_wql, $mp_id, $mp_add, $payview, $stubname, $const, $lolbin1, $lolbin2)
}
