"""Permutation Engine — turn a handful of seeds into candidate tenant strings.

The transform rules live in ``wordlists/transforms.yaml`` so they can be tuned
without touching code. Quality over quantity: 5-15 good seeds run through a
tight transform set beat a 500-word garbage dump.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

import yaml

from .models import Candidate

# Tenant labels are DNS-ish: lowercase alnum plus hyphen/underscore, no leading
# or trailing separator. Anything else can't be a real subdomain label anyway.
_VALID = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")


def _clean(word: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", word.strip().lower())


def _apply_separators(left: str, right: str, separators: Iterable[str]) -> set[str]:
    out = set()
    for sep in separators:
        out.add(f"{left}{sep}{right}")
    return out


def load_transforms(path: str | Path) -> dict:
    """Load the transform rules. Falls back to sane built-in defaults."""

    defaults = {
        "separators": ["", "-", "_"],
        "suffixes": [
            "corp", "inc", "group", "hq", "io", "app",
            "dev", "staging", "stage", "prod", "test", "qa", "uat",
            "sandbox", "demo", "internal",
            "us", "eu", "uk", "apac", "us1", "eu1",
        ],
        "prefixes": ["dev", "staging", "internal"],
    }
    p = Path(path)
    if not p.exists():
        return defaults
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    for key in defaults:
        data.setdefault(key, defaults[key])
    return data


def permute(seeds: Iterable[str], transforms: dict, *, max_candidates: int = 5000) -> list[Candidate]:
    """Expand seeds into a deduplicated, validated list of candidates.

    Output is capped at ``max_candidates`` to keep accidental seed explosions
    from melting a scan; the raw seeds always survive the cap.
    """

    separators = transforms.get("separators", ["", "-", "_"])
    suffixes = transforms.get("suffixes", [])
    prefixes = transforms.get("prefixes", [])

    # Dedupe seeds while preserving first-seen order.
    raw_seeds = list(dict.fromkeys(s for s in (_clean(x) for x in seeds) if s))
    candidates: dict[str, str] = {}  # tenant -> source

    def add(tenant: str, source: str) -> None:
        if _VALID.match(tenant):
            candidates.setdefault(tenant, source)

    for seed in raw_seeds:
        add(seed, "seed")
        for suf in suffixes:
            for t in _apply_separators(seed, suf, separators):
                add(t, f"suffix:{suf}")
        for pre in prefixes:
            for t in _apply_separators(pre, seed, separators):
                add(t, f"prefix:{pre}")

    # Seeds first so they survive the cap, then the rest in insertion order.
    ordered = [Candidate(tenant=s, source="seed") for s in raw_seeds if s in candidates]
    seen = {c.tenant for c in ordered}
    for tenant, source in candidates.items():
        if tenant not in seen:
            ordered.append(Candidate(tenant=tenant, source=source))

    return ordered[:max_candidates]
