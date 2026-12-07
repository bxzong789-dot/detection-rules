#!/usr/bin/env python3
"""Lint and compile the detection rules in this repo.

Run: python tests/test_rules.py
Exits non-zero on any failure, so CI can use it directly.
"""
from __future__ import annotations

import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
YARA_REQUIRED = {"description", "author", "date", "reference"}
SIGMA_REQUIRED = {"title", "id", "logsource", "detection"}


def check_yara() -> list[str]:
    import yara

    errors: list[str] = []
    for path in sorted((ROOT / "yara").glob("*.yar")):
        try:
            yara.compile(filepath=str(path))
        except yara.SyntaxError as exc:
            errors.append(f"{path.name}: compile error: {exc}")
            continue
        # yara-python exposes no meta after compile(), so check the source block.
        text = path.read_text(encoding="utf-8")
        for block in text.split("rule ")[1:]:
            name = block.split("{", 1)[0].strip()
            if "meta:" not in block:
                errors.append(f"{path.name}:{name}: missing meta block")
                continue
            meta_block = block.split("meta:", 1)[1].split("strings:", 1)[0]
            missing = {key for key in YARA_REQUIRED if key not in meta_block}
            if missing:
                errors.append(f"{path.name}:{name}: missing meta {sorted(missing)}")
    return errors


def check_sigma() -> list[str]:
    errors: list[str] = []
    seen: dict[str, str] = {}
    for path in sorted((ROOT / "sigma").glob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: yaml error: {exc}")
            continue
        missing = SIGMA_REQUIRED - set(doc or {})
        if missing:
            errors.append(f"{path.name}: missing keys {sorted(missing)}")
        rule_id = (doc or {}).get("id")
        if rule_id in seen:
            errors.append(f"{path.name}: duplicate id {rule_id} (also in {seen[rule_id]})")
        elif rule_id:
            seen[rule_id] = path.name
    return errors


def main() -> int:
    errors = check_yara() + check_sigma()
    if errors:
        print("FAIL")
        for err in errors:
            print("  -", err)
        return 1
    yara_count = len(list((ROOT / "yara").glob("*.yar")))
    sigma_count = len(list((ROOT / "sigma").glob("*.yml")))
    print(f"OK: {yara_count} yara file(s), {sigma_count} sigma file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
