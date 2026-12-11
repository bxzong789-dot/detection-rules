# Regression log

Full-corpus YARA regression of every rule in `yara/`. Each run is a new section; the
newest is on top.

---

## 2026-12-11: second full regression, MopsStealer rules consolidated

**What changed before this run:** `yara/mops_stealer.yar` was added. It is synced from
the repo-a analysis [`samples/mops-stealer-2026`](https://github.com/bxzong789-dot/malware-analysis-notes/tree/main/samples/mops-stealer-2026).
The rule bodies are byte-for-byte the repo-a version. This was checked by comparing the
files with comment headers and `reference`/`source` lines removed. As in the first
consolidation, `reference` points to the repo-a directory and the external URL moved to
`source`. The other five files are unchanged since 2026-12-08.

**Engine:** `yara-python 4.5.4` (libyara 4.5.4). Rules compiled per file; every file
scanned with all six.

### Rule set (6 files, 12 rules)

The first run's 9 rules, plus:

| File | Rule | Confidence | Scope |
|---|---|---|---|
| `mops_stealer.yar` | `MAL_MopsStealer_Strenc_Structure` | medium | family candidate (structure + code) |
| | `MAL_MopsStealer_Build_fa294a9c` | high | build |
| | `HUNT_RuntimeBroker_VersionInfo_Unsigned` | medium | generic masquerade hunt, not family-specific |

### Corpus (33 files, unchanged)

This is the same 33-file set as the first run: 28 MZ/PE files and 5 non-PE files. The
MopsStealer sample `fa294a9c80d8` was **already in** the first run's corpus, as one of the
negatives. What is new is the rule file, not the sample.

### Hit matrix

Rows are the files with any hit. The other 24 files hit nothing.

| File (SHA-256 prefix) | Identity | wannacry | njrat | rust_clr_loader | solaris_loader | atom_stealer | mops_stealer |
|---|---|---|---|---|---|---|---|
| `ed01ebfbc9eb` | WannaCry 2.0 dropper | **Core + Bundle** | - | - | - | - | - |
| `f9e7d9c511a4` | njRAT 0.7d, wipbet594 campaign | - | **Core + Stub_Config** | - | - | - | - |
| `3aef448ba459` | njRAT 0.7d, other build | - | **Stub_Config** | - | - | - | - |
| `dff440071c08` | Rust CLR loader, x64 | - | - | **hit** | - | - | - |
| `173fcaa6b84b` | Rust CLR loader, x86 (AsyncRAT payload) | - | - | **hit** | - | - | - |
| `f713b64538a1` | SolarisLoader 3.2 | - | - | - | **XorConfig + Stonemill** | - | - |
| `c2ef45750d75` | SolarisLoader 1.8.2 | - | - | - | **XorConfig** | - | - |
| `72c10cdf68be` | AtomStealer build 84ZMURW7 | - | - | - | - | **Namespaces + Build** | **HUNT** |
| `fa294a9c80d8` | MopsStealer build fa294a9c | - | - | - | - | - | **Structure + Build + HUNT** |

**Negatives, 0 hits across all 12 rules:** `clean/putty.exe`, `Win32.AgentTesla.exe`,
Bladabindi `hostr.exe`, all 12 files of njRAT 0.6.4, and the other 9 staging samples
(RemusStealer, ZigClipper, OfxStealer, .NET ransomware test, DeadWaveRAT, MedusaLocker,
StaticMesh DLL, AgentTesla MSI, Mirai ELF).

**Result:** 9/33 files hit, all intended. **After the MopsStealer rules were added,
there are 0 new false positives.** The one cross-family hit is
`HUNT_RuntimeBroker_VersionInfo_Unsigned` on AtomStealer. That hit is a true positive:
the AtomStealer sample also poses as RuntimeBroker (FileDescription `RuntimeBroker`,
ProductName `Microsoft Windows`) and is unsigned. The hunt rule is documented as
masquerade-level, not family-level. Neither MopsStealer family rule hits AtomStealer.

### Drift against the first run (2026-12-08)

| Rule set | 2026-12-08 | 2026-12-11 | Drift |
|---|---|---|---|
| the 9 rules of the first run | 8/33 files, matrix above minus the `mops_stealer` column | identical per file and per rule | **None.** |
| `mops_stealer.yar` (new) | not present; `fa294a9c80d8` hit by 0 of 9 rules | `fa294a9c80d8`: all 3; `72c10cdf68be`: HUNT only | new rules only; matches the repo-a validation (2026-12-11) exactly |

### Margin check (near misses)

This uses the same method as the first run: each rule's strings are compiled as one
ungated rule (`any of them`) and run over every file that is not that rule's target.

| Rule | Non-target files with any string | Note |
|---|---|---|
| `MAL_MopsStealer_Strenc_Structure` | 0 | |
| `MAL_MopsStealer_Build_fa294a9c` | 0 | |
| `Backdoor_njRAT_Stub_Config_Strings` | 2 | unchanged: njRAT 0.6.4 `njRAT.exe` and `stub.il`, 2 of 6, one short of a hit |
| `RustCLRLoaderStub_BatCloak_2026` | 1 | unchanged: `Mono.Cecil.dll`, `$clr2` + `$clr4` only |
| `Backdoor_njRAT_2026_Core` | 1 | `3aef448ba459` (the other njRAT 0.7d build) has the generic `$stub` and `$ver` but none of the campaign strings. It is listed here for completeness: the first run counted every njRAT build as a target for both njRAT rules. This is a same-family build, not a cross-family risk. |
| all other string rules | 0 | |

`HUNT_RuntimeBroker_VersionInfo_Unsigned` and
`SolarisLoader_StonemillMasquerade_DecoyImports` have no strings (PE module only).

### Handling

No rule was changed and nothing was rejected. The two repo-a README items from the first
run (njRAT hash typo, Rust-loader "WARDEN bot" label) are still open there.

### CI

Pending at the time of this commit. The previous workflow run (`a88f45f`, 2026-12-08)
has been stuck in `queued` and was left alone. Pushing this commit should trigger a
fresh `push` run for the new HEAD. Its id and conclusion are recorded below in a
follow-up commit. Locally, `python tests/test_rules.py` passes:
`OK: 6 yara file(s), 4 sigma file(s)`.

**CI run 48836537244: success.** The run was triggered by the `push` of `1b19a6e`. It
was created 2026-12-11T17:27:56Z (2 s after the push) and completed 2026-12-11T17:28:14Z.
Every step succeeded. `Lint and compile rules` printed `OK: 6 yara file(s), 4 sigma file(s)`.
`Validate Sigma syntax` (`sigma check`, non-blocking because of `|| true`) printed
`Found 0 errors, 0 condition errors and 3 issues`. Those 3 issues are advisory and are
not addressed in this run. This is the first completed run since 2026-12-07 (`cc0ff8a`).
The 2026-12-08 run for `a88f45f` (48184955990) is still listed as `queued` and was not
touched.

---

## 2026-12-08: first full regression after consolidation

**What changed before this run:** the YARA rules for five families were consolidated
from the analysis repo ([malware-analysis-notes](https://github.com/bxzong789-dot/malware-analysis-notes))
into `yara/`, one file per family. The rule bodies (strings and conditions) are
byte-for-byte the repo-a versions. This was checked by comparing each file with comment
headers and `reference`/`source` meta lines removed. The only edits are in the meta block:
`reference` now points to the repo-a analysis directory, and the previous external URL
(MalwareBazaar / theZoo / Spamhaus) moved to `source`. The `wannacry.yar` and `njrat.yar`
already in this repo were identical to repo-a apart from meta, so there was no
"keep the better version" decision to make.

**Engine:** `yara-python 4.5.4` (libyara 4.5.4). Rules compiled per file; every file
scanned with all five.

### Rule set (5 files, 9 rules)

| File | Rule | Confidence | Scope |
|---|---|---|---|
| `wannacry.yar` | `Ransom_WannaCry_Core_Markers` | high | family |
| | `Ransom_WannaCry_Resource_Bundle` | medium | dropper triage |
| `njrat.yar` | `Backdoor_njRAT_2026_Core` | high | campaign (wipbet594) |
| | `Backdoor_njRAT_Stub_Config_Strings` | medium | family |
| `rust_clr_loader.yar` | `RustCLRLoaderStub_BatCloak_2026` | medium | loader builder |
| `solaris_loader.yar` | `SolarisLoader_XorEncodedConfigStrings` | medium | family |
| | `SolarisLoader_StonemillMasquerade_DecoyImports` | low | build |
| `atom_stealer.yar` | `Stealer_AtomStealer_DotNet_Namespaces` | high | family |
| | `Stealer_AtomStealer_Build_84ZMURW7` | high | build |

### Corpus (33 files)

Every file under the local `samples/` tree except archives (`.zip`) and analysis
text/JSON. That is 28 MZ/PE files plus 5 non-PE files: the AgentTesla MSI (scanned raw,
not unpacked), the Mirai ARM ELF, and njRAT 0.6.4's `Stub.manifest`, `stub.il` and
`GeoIP.dat`. All 14 `staging/` archives are extracted under `mb-2026-12/`, so the
archives are not scanned twice. Binaries are not in this repo; hashes are SHA-256.

### Hit matrix

Rows are the files with any hit. The other 25 files hit nothing.

| File (SHA-256 prefix) | Identity | wannacry | njrat | rust_clr_loader | solaris_loader | atom_stealer |
|---|---|---|---|---|---|---|
| `ed01ebfbc9eb` | WannaCry 2.0 dropper | **Core + Bundle** | - | - | - | - |
| `f9e7d9c511a4` | njRAT 0.7d, wipbet594 campaign | - | **Core + Stub_Config** | - | - | - |
| `3aef448ba459` | njRAT 0.7d, other build (MB signature `njrat`) | - | **Stub_Config** | - | - | - |
| `dff440071c08` | Rust CLR loader, x64 | - | - | **hit** | - | - |
| `173fcaa6b84b` | Rust CLR loader, x86 (AsyncRAT payload) | - | - | **hit** | - | - |
| `f713b64538a1` | SolarisLoader 3.2 | - | - | - | **XorConfig + Stonemill** | - |
| `c2ef45750d75` | SolarisLoader 1.8.2 | - | - | - | **XorConfig** | - |
| `72c10cdf68be` | AtomStealer build 84ZMURW7 | - | - | - | - | **Namespaces + Build** |

**Negatives, 0 hits across all 9 rules:**
- `clean/putty.exe`
- `Win32.AgentTesla.exe`
- Bladabindi `hostr.exe`
- all 12 files of njRAT 0.6.4 (`njRAT.exe`, 8 DLLs, `.il`, `.manifest`, `GeoIP.dat`)
- the other 10 staging samples (RemusStealer, ZigClipper, OfxStealer, .NET ransomware
  test, DeadWaveRAT, MopsStealer, MedusaLocker, StaticMesh DLL, AgentTesla MSI, Mirai ELF)

**Result:** 8/33 files hit, all intended. 0 false positives.

### Margin check (near misses)

Each rule's strings were compiled as one ungated rule (`any of them`, no MZ/filesize/
import gate) and run over every file that is not that rule's target:

| Rule | Non-target files with any string | Closest |
|---|---|---|
| `Backdoor_njRAT_Stub_Config_Strings` (needs 3 of 6) | 2 | njRAT 0.6.4 `njRAT.exe` and `stub.il`: 2 of 6 (`Execute ERROR`, `Updating To `). **One string short of a hit.** |
| `RustCLRLoaderStub_BatCloak_2026` | 1 | njRAT 0.6.4 `Mono.Cecil.dll`: `$clr2` + `$clr4` only. It lacks `/rustc/`, the `CLRCreateInstance` import and 6 of the other 9, so it is far from a hit. |
| all other string rules | 0 | none |

`SolarisLoader_StonemillMasquerade_DecoyImports` has no strings (PE-module only). The
only file it matches is `f713b645`.

### Drift against the analysis READMEs

None of the five rule files was modified after its validation commit in repo-a. The
differences below come from a larger corpus or from the README text itself.

| Family | README validation (repo-a) | This run | Drift / explanation |
|---|---|---|---|
| WannaCry | 2026-12-07, 5 files; both rules on `ed01ebfb`, 4 negatives clean | same, on 33 files | None. Corpus grew 5 → 33 with no new hits. |
| njRAT | 2026-12-08, 6 files; both rules on the campaign sample; 0.6.4 "matches neither rule" | campaign sample: both rules. 0.6.4: 0/12 files. **New:** `Stub_Config_Strings` hits `3aef448ba459` | **Corpus growth, true positive.** `3aef448ba459` was not in the corpus when the README was written. MalwareBazaar signature is `njrat`. It has 8 of 10 njRAT strings, including `0.7d` (UTF-16), `Stub.exe` and the `\|'\|'\|` field separator. It lacks the `NYAN CAT` mutex and `wipbet594`, so the campaign rule correctly misses it. This is the README's stated design ("works for other njRAT builds"), now measured on a second build. **README error:** the validation block lists the sample as `f9e7d9fb…20cb65`. The real prefix is `f9e7d9c5…`. The hash in `rules/njrat.yar` meta is correct. |
| Rust CLR loader | 2026-12-08, 17 required + 10 extended PE; ELF and MSI not scanned; 2 hits | 2 hits on 33 files, MSI (raw) and ELF included | No result drift. **Label drift:** the validation table still calls `f713b64538a1…` "(WARDEN bot)". The same README's header and the solaris-loader-2026 analysis re-attribute it to SolarisLoader 3.2. |
| SolarisLoader | 2026-12-08, 18 required + 14 extended; family rule on both versions, build rule on 3.2 only | identical | None. |
| AtomStealer | 2026-12-08, the same 33-file corpus; 1/33 | identical | None. |

### Handling

- No rule changed. No hit contradicts a rule's stated scope, and nothing was rejected.
- The njRAT family rule's 1-string margin against the 0.6.4 builder is recorded here as a
  known weak point. It is not tightened in this run: the one extra family hit is a
  confirmed njRAT, and tightening without a third build to test against would be guessing.
- The two README items in repo-a (njRAT hash typo, Rust-loader "WARDEN bot" label) are
  left for the next repo-a analysis commit. This run only touches this repo.

### Families analysed but without a rule

All five analysed families now have rules here. The staging samples with no analysis yet
(RemusStealer, ZigClipper, OfxStealer, DeadWaveRAT, MopsStealer, MedusaLocker, StaticMesh,
AgentTesla MSI, Mirai downloader, .NET ransomware test) have no rules, because no analysis
backs them.

### CI

The workflow did not run for this regression. See the commit message for the API
evidence: GitHub Actions has not completed a run for this repository since 2026-12-07,
and the one queued run cannot be accessed. The local equivalent, `python tests/test_rules.py`,
passes: `OK: 5 yara file(s), 4 sigma file(s)`.
