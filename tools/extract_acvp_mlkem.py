#!/usr/bin/env python3
## Copyright (C) 2026 Vlang Science / The VPQC Contributors
## Licensed under MIT
"""Extract the trimmed NIST ACVP ML-KEM-768 corpus used by `mlkem/acvp_test.v`.

Source of truth: `usnistgov/ACVP-Server` `internalProjection.json` files
(those merge prompt + expectedResults per test case) at the pinned commit
below. The extractor keeps only the ML-KEM-768 AFT groups:

- `ML-KEM-keyGen-FIPS203` tgId 2 -> `mlkem/testdata/acvp_ml_kem_768_keygen.json`
- `ML-KEM-encapDecap-FIPS203` tgId 2 (function=encapsulation)
  -> `mlkem/testdata/acvp_ml_kem_768_encapdecap.json`

Hex is normalized to lowercase and the upstream `tcId` field is kept as
`tcid` so the JSON decodes directly into the V test structs. The encapDecap
projection also carries `dk`; it is kept so the V test can additionally
verify `decaps(dk, c) == k`.

Usage:
    python3 tools/extract_acvp_mlkem.py [--keygen PATH] [--encapdecap PATH]
                                        [--out-dir PATH]

Without input paths the pinned upstream files are downloaded. Re-running
must reproduce the committed corpus byte-for-byte; the SHA-256 of each
output is printed and recorded in `docs/ACVP_EVIDENCE.md`.

Redistribution terms: see the NIST license notice in `docs/ACVP_EVIDENCE.md`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

PINNED_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE_URL = (
    "https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
    f"{PINNED_COMMIT}/gen-val/json-files"
)
KEYGEN_URL = f"{BASE_URL}/ML-KEM-keyGen-FIPS203/internalProjection.json"
ENCAPDECAP_URL = f"{BASE_URL}/ML-KEM-encapDecap-FIPS203/internalProjection.json"
PARAMETER_SET = "ML-KEM-768"


def load_projection(path: str | None, url: str) -> dict:
    if path:
        raw = Path(path).read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
            raw = response.read()
    doc = json.loads(raw)
    if not isinstance(doc, dict) or "testGroups" not in doc:
        raise ValueError(f"unexpected ACVP projection shape from {path or url}")
    return doc


def pick_group(doc: dict, function: str | None) -> dict:
    for group in doc["testGroups"]:
        if group.get("parameterSet") != PARAMETER_SET:
            continue
        if group.get("testType") != "AFT":
            continue
        if function is not None and group.get("function") != function:
            continue
        return group
    raise ValueError(f"no AFT group for {PARAMETER_SET} function={function}")


def lower(value: str) -> str:
    return value.lower()


def keygen_corpus(doc: dict) -> dict:
    group = pick_group(doc, None)
    tests = [
        {
            "tcid": t["tcId"],
            "d": lower(t["d"]),
            "z": lower(t["z"]),
            "ek": lower(t["ek"]),
            "dk": lower(t["dk"]),
        }
        for t in group["tests"]
    ]
    return {
        "source": "usnistgov/ACVP-Server ML-KEM-keyGen-FIPS203 internalProjection.json",
        "pinned_commit": PINNED_COMMIT,
        "vs_id": doc.get("vsId"),
        "parameter_set": PARAMETER_SET,
        "test_type": "AFT",
        "tg_id": group["tgId"],
        "tests": tests,
    }


def encapdecap_corpus(doc: dict) -> dict:
    group = pick_group(doc, "encapsulation")
    tests = [
        {
            "tcid": t["tcId"],
            "ek": lower(t["ek"]),
            "dk": lower(t["dk"]),
            "m": lower(t["m"]),
            "c": lower(t["c"]),
            "k": lower(t["k"]),
        }
        for t in group["tests"]
    ]
    return {
        "source": "usnistgov/ACVP-Server ML-KEM-encapDecap-FIPS203 internalProjection.json",
        "pinned_commit": PINNED_COMMIT,
        "vs_id": doc.get("vsId"),
        "parameter_set": PARAMETER_SET,
        "test_type": "AFT",
        "tg_id": group["tgId"],
        "tests": tests,
    }


def write_corpus(corpus: dict, out_path: Path) -> str:
    payload = json.dumps(corpus, indent=1, sort_keys=False) + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(payload, encoding="utf-8")
    return hashlib.sha256(payload.encode()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keygen", help="local keyGen internalProjection.json")
    parser.add_argument("--encapdecap", help="local encapDecap internalProjection.json")
    parser.add_argument(
        "--out-dir",
        default=str(Path(__file__).resolve().parent.parent / "mlkem" / "testdata"),
        help="output directory (default: mlkem/testdata)",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    keygen = keygen_corpus(load_projection(args.keygen, KEYGEN_URL))
    encap = encapdecap_corpus(load_projection(args.encapdecap, ENCAPDECAP_URL))
    for corpus, name in (
        (keygen, "acvp_ml_kem_768_keygen.json"),
        (encap, "acvp_ml_kem_768_encapdecap.json"),
    ):
        digest = write_corpus(corpus, out_dir / name)
        print(f"{name}: {len(corpus['tests'])} cases sha256={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
