# detection-rules

YARA and Sigma rules derived from hands-on sample analysis, each with the evidence
that justifies it. Rules are linted and compiled in CI on every push.

## Rules

YARA (`yara/`). One file per family. Each rule's `reference` points to the analysis
directory in [malware-analysis-notes](https://github.com/bxzong789-dot/malware-analysis-notes),
which holds the evidence behind it.

- `wannacry.yar`
  - `Ransom_WannaCry_Core_Markers`: high confidence. Key identifier `WNcry@2ol7`
    plus the encrypted-file header `WANACRY!` or the worker name `tasksche.exe`.
  - `Ransom_WannaCry_Resource_Bundle`: medium confidence. Needs 3 or more of the
    `.wnry` resource names and companion executables. For rebuilt droppers.
- `njrat.yar`
  - `Backdoor_njRAT_2026_Core`: high confidence, campaign-level (wipbet594 C2).
  - `Backdoor_njRAT_Stub_Config_Strings`: medium confidence, family-level stub strings.
- `rust_clr_loader.yar`
  - `RustCLRLoaderStub_BatCloak_2026`: medium confidence. Rust CLR-hosting loader
    builder. Does not identify the payload family.
- `solaris_loader.yar`
  - `SolarisLoader_XorEncodedConfigStrings`: medium confidence, family-level. Matches
    single-byte-XOR protocol strings with any key.
  - `SolarisLoader_StonemillMasquerade_DecoyImports`: low confidence, build-level.
- `atom_stealer.yar`
  - `Stealer_AtomStealer_DotNet_Namespaces`: high confidence, family-level.
  - `Stealer_AtomStealer_Build_84ZMURW7`: high confidence, build-level (operator config).
- `mops_stealer.yar`
  - `MAL_MopsStealer_Strenc_Structure`: medium confidence, family candidate. Needs an
    x64 KERNEL32-only PE with a `.strenc` section and the string-decoder code pattern.
  - `MAL_MopsStealer_Build_fa294a9c`: high confidence, build-level (version info + AES key).
  - `HUNT_RuntimeBroker_VersionInfo_Unsigned`: medium confidence, generic hunt. The version
    info claims RuntimeBroker but the file is unsigned. Also hits AtomStealer, which uses
    the same disguise.

Sigma (`sigma/`)

- `wannacry_companion_execution.yml` — process creation of `tasksche.exe`,
  `taskdl.exe`, `taskse.exe` (T1204).
- `wannacry_acl_regrant.yml` — `icacls /grant Everyone:F /T` (T1222.001). Medium
  level; documented false positives are administrative scripts.
- `njrat_wipbet_c2_beacon.yml` — network connection to the wipbet594 campaign C2
  (T1095). Medium level.
- `njrat_stub_selfdelete.yml` — njRAT-style delayed self-delete through `cmd.exe`
  (T1070.004). Low level.

## Validation

Full-corpus regression of all YARA rules (33 files, hit matrix, near misses, drift
against the analysis notes and against earlier runs): [`REGRESSION.md`](REGRESSION.md).
Runs so far: 2026-12-08 (5 files, 9 rules) and 2026-12-11 (6 files, 12 rules).

Original WannaCry true-positive / true-negative run on 2026-12-07 (`yara-python 4.5.4`):

```
WannaCry dropper (ed01ebfb…e41aa)   both rules
Bladabindi hostr.exe                -
AgentTesla (Win32.AgentTesla.exe)   -
njRAT v0.6.4                        -
PuTTY 0.83 (clean PE)               -
```

The negative set is deliberately mixed: two unrelated .NET families, one unrelated
native family, one clean signed binary.

## CI

`.github/workflows/validate.yml` runs `tests/test_rules.py`, which

1. compiles every `.yar` file,
2. asserts each YARA rule carries `description`, `author`, `date`, `reference`,
3. parses every Sigma file and asserts `title`, `id`, `logsource`, `detection`,
4. rejects duplicate Sigma `id` values.

## Adding a rule

A rule is only accepted with: the sample hash in `meta`, a reference URL, a stated
false-positive class, and a note in the PR describing which negative samples it was
tested against.
