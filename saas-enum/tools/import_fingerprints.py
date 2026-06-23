#!/usr/bin/env python3
"""Bootstrap the registry from community fingerprint datasets (Appendix B).

Ingests the `can-i-take-over-xyz` fingerprint JSON (and is structured so other
sources — Nuclei takeover templates, subjack data — can be added) and emits
registry blocks in our schema. Output is meant to be *reviewed and de-duped*,
not trusted blindly: hand-verify the high-value entries before relying on them.

Usage:
    python tools/import_fingerprints.py \
        --can-i-take-over-xyz fingerprints.json \
        --out registry/_imported.yaml

Get the source list from:
    https://github.com/EdOverflow/can-i-take-over-xyz
    (raw: fingerprints.json)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import yaml


def _slug(service: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", service.lower()).strip("_") or "unknown"


def _guess_pattern(cname: str | str_list) -> str | None:  # noqa: F821 - typing alias below
    """Turn a CNAME target like 'github.io' into a '{tenant}.github.io' pattern."""
    if isinstance(cname, list):
        cname = cname[0] if cname else ""
    cname = (cname or "").strip().strip(".")
    if not cname or " " in cname:
        return None
    # Strip any leading wildcard / label the dataset already includes.
    cname = re.sub(r"^\*\.", "", cname)
    return f"https://{{tenant}}.{cname}"


str_list = list  # alias so the annotation above reads naturally


def from_can_i_take_over_xyz(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[dict] = []
    seen: set[str] = set()

    for entry in data:
        service = entry.get("service")
        if not service:
            continue
        pid = _slug(service)
        if pid in seen:
            continue

        cname = entry.get("cname") or []
        pattern = _guess_pattern(cname)
        if not pattern:
            continue

        fingerprint = entry.get("fingerprint")
        negatives = [fingerprint] if fingerprint else []
        # Use the host's brand token as a weak positive; verify by hand later.
        host = urlparse(pattern.replace("{tenant}", "x")).hostname or ""
        positive_token = host.split(".")[-2] if host.count(".") >= 1 else service

        seen.add(pid)
        out.append({
            "id": pid,
            "name": service,
            "category": "imported",
            "tenancy": "subdomain",
            "patterns": [pattern],
            "detection": {
                "method": "both",
                "valid_status": [200, 301, 302, 401, 403],
                "fingerprints": {
                    "positive": [positive_token],
                    "negative": negatives,
                },
            },
            "accessibility": {
                "exposed_if_status": [200],
                "gated_if_status": [401, 403],
            },
            "notes": "IMPORTED from can-i-take-over-xyz — verify positive fingerprint by hand.",
        })
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--can-i-take-over-xyz", type=Path,
                    help="Path to fingerprints.json from EdOverflow/can-i-take-over-xyz")
    ap.add_argument("--out", type=Path, required=True, help="Output registry YAML")
    args = ap.parse_args(argv)

    blocks: list[dict] = []
    if args.can_i_take_over_xyz:
        if not args.can_i_take_over_xyz.exists():
            print(f"error: {args.can_i_take_over_xyz} not found", file=sys.stderr)
            return 2
        blocks.extend(from_can_i_take_over_xyz(args.can_i_take_over_xyz))

    if not blocks:
        print("error: no input sources given (try --can-i-take-over-xyz)", file=sys.stderr)
        return 2

    header = ("# AUTO-IMPORTED registry blocks — REVIEW AND VERIFY before trusting.\n"
              "# Positive fingerprints are best-effort guesses; hand-check each one.\n")
    args.out.write_text(header + yaml.safe_dump(blocks, sort_keys=False), encoding="utf-8")
    print(f"wrote {len(blocks)} platforms to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
