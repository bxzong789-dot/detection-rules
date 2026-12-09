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

Sigma (`sigma/`)

- `wannacry_companion_execution.yml` — process creation of `tasksche.exe`,
  `taskdl.exe`, `taskse.exe` (T1204).
- `wannacry_acl_regrant.yml` — `icacls /grant Everyone:F /T` (T1222.001). Medium
  level; documented false positives are administrative scripts.

## Validation

Full-corpus regression of all YARA rules (33 files, hit matrix, near misses, drift
against the analysis notes): [`REGRESSION.md`](REGRESSION.md).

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
