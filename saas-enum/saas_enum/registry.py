"""Load and validate the platform registry (``registry/*.yaml``).

The registry is *data, not code* — the tool's reach scales with it. This module
turns the YAML into validated ``Platform`` objects and fails loudly on a bad
entry rather than silently dropping it (a malformed pattern that never matches
is worse than a crash you can fix).
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import (
    Accessibility,
    Detection,
    Fingerprints,
    Platform,
    Tenancy,
)


class RegistryError(ValueError):
    """Raised when a registry entry is structurally invalid."""


def _parse_platform(raw: dict, source: str) -> Platform:
    missing = [k for k in ("id", "name", "category", "tenancy", "patterns") if k not in raw]
    if missing:
        raise RegistryError(f"{source}: entry missing required keys {missing}: {raw!r}")

    try:
        tenancy = Tenancy(raw["tenancy"])
    except ValueError as exc:
        raise RegistryError(
            f"{source}: platform {raw['id']!r} has invalid tenancy {raw['tenancy']!r}"
        ) from exc

    patterns = raw["patterns"]
    if not isinstance(patterns, list) or not patterns:
        raise RegistryError(f"{source}: platform {raw['id']!r} needs a non-empty patterns list")
    for p in patterns:
        if "{tenant}" not in p:
            raise RegistryError(
                f"{source}: platform {raw['id']!r} pattern {p!r} has no {{tenant}} placeholder"
            )

    det_raw = raw.get("detection", {}) or {}
    fp_raw = det_raw.get("fingerprints", {}) or {}
    detection = Detection(
        method=det_raw.get("method", "both"),
        valid_status=list(det_raw.get("valid_status", [200, 301, 302, 401, 403])),
        fingerprints=Fingerprints(
            positive=list(fp_raw.get("positive", []) or []),
            negative=list(fp_raw.get("negative", []) or []),
        ),
    )

    acc_raw = raw.get("accessibility", {}) or {}
    accessibility = Accessibility(
        exposed_if_status=list(acc_raw.get("exposed_if_status", [200])),
        gated_if_status=list(acc_raw.get("gated_if_status", [401, 403])),
    )

    return Platform(
        id=raw["id"],
        name=raw["name"],
        category=raw["category"],
        tenancy=tenancy,
        patterns=patterns,
        detection=detection,
        accessibility=accessibility,
        notes=raw.get("notes", ""),
    )


def load_registry(registry_dir: str | Path) -> list[Platform]:
    """Load every ``*.yaml`` under ``registry_dir`` into ``Platform`` objects.

    Duplicate platform ids across files are rejected — they make findings
    ambiguous and usually mean a copy/paste mistake.
    """

    registry_dir = Path(registry_dir)
    if not registry_dir.is_dir():
        raise RegistryError(f"registry directory not found: {registry_dir}")

    platforms: list[Platform] = []
    seen: dict[str, str] = {}

    for path in sorted(registry_dir.glob("*.yaml")):
        try:
            docs = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        except yaml.YAMLError as exc:
            raise RegistryError(f"{path}: invalid YAML: {exc}") from exc
        if not isinstance(docs, list):
            raise RegistryError(f"{path}: expected a list of platforms, got {type(docs).__name__}")

        for raw in docs:
            if not isinstance(raw, dict):
                raise RegistryError(f"{path}: each entry must be a mapping, got {raw!r}")
            platform = _parse_platform(raw, path.name)
            if platform.id in seen:
                raise RegistryError(
                    f"duplicate platform id {platform.id!r} in {path.name} "
                    f"(first defined in {seen[platform.id]})"
                )
            seen[platform.id] = path.name
            platforms.append(platform)

    if not platforms:
        raise RegistryError(f"no platforms loaded from {registry_dir} — is it empty?")
    return platforms
