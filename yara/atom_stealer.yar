/*
   Synced from repo-a: https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/atom-stealer-2026/rules/atom_stealer.yar
   Canonical analysis, evidence and validation notes live there.
*/

/*
   AtomStealer (.NET, Discord-webhook exfil) — PE detection rules
   Built from static analysis of sample 72c10cdf68be23aec1391526e1a349d6153cfbfffcae0d798fa84b5564cc75f1
   (MalwareBazaar, tags AtomStealer/exe/stealer)
   Author: bxzong789-dot
   Date: 2026-12-08
*/

import "pe"

rule Stealer_AtomStealer_DotNet_Namespaces
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/atom-stealer-2026"
        description = "AtomStealer family: unobfuscated Atom.* namespace layout plus Discord-webhook / config-crypto method names in the #Strings heap"
        author      = "bxzong789-dot"
        date        = "2026-12-08"
        source      = "https://bazaar.abuse.ch/sample/72c10cdf68be23aec1391526e1a349d6153cfbfffcae0d798fa84b5564cc75f1/"
        hash        = "72c10cdf68be23aec1391526e1a349d6153cfbfffcae0d798fa84b5564cc75f1"
        family      = "AtomStealer"
        confidence  = "high"
        scope       = "family (any build that keeps the Atom.* namespaces unrenamed)"

    strings:
        // namespaces (ASCII, #Strings heap)
        $ns1 = "Atom.Clipper" ascii
        $ns2 = "Atom.Modules.Implant" ascii
        $ns3 = "Atom.Modules.Keylogger" ascii
        $ns4 = "Atom.Target.Messengers" ascii
        $ns5 = "Atom.Target.Browsers.Chromium" ascii
        // type / method names (ASCII, #Strings heap)
        $m1 = "DiscordWebHook" ascii
        $m2 = "UploadBytesToWebhook" ascii
        $m3 = "UploadFileToWebhook" ascii
        $m4 = "WebhookIsValid" ascii
        $m5 = "GetTelegramSessions" ascii
        $m6 = "DecryptConfig" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        pe.imports("mscoree.dll", "_CorExeMain") and
        3 of ($ns*) and 3 of ($m*)
}

rule Stealer_AtomStealer_Build_84ZMURW7
{
    meta:
        reference   = "https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/atom-stealer-2026"
        description = "AtomStealer build 84ZMURW7: builder mutex + encrypted webhook config / config salt (UTF-16 #US heap)"
        author      = "bxzong789-dot"
        date        = "2026-12-08"
        source      = "https://bazaar.abuse.ch/sample/72c10cdf68be23aec1391526e1a349d6153cfbfffcae0d798fa84b5564cc75f1/"
        hash        = "72c10cdf68be23aec1391526e1a349d6153cfbfffcae0d798fa84b5564cc75f1"
        family      = "AtomStealer"
        confidence  = "high"
        scope       = "build (operator config); expect it to miss re-built stubs"

    strings:
        $mutex = "84ZMURW7DY7PMXI9JASH" wide
        $cfg   = "ENCRYPTED:IJWVaQw9UMf0lptM8NgGqa3Qpv7eC6ZT6WiRr1Bc" wide
        $salt  = "/DfR3SSxzls0JQ7dM/h6iLASlWo167j1JxZfnfoqtAVOjLSK" wide
        $dbg   = "=== Atom Debug Log ===" wide

    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        $mutex and ($cfg or $salt) and $dbg
}
