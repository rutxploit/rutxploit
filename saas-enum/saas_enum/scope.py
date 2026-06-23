"""Scope gating — the tool refuses to run against orgs not explicitly authorized.

Recon against assets you have no authorization to test is how people get banned
(or charged). ``scope.yaml`` is the allow-list; an org is in scope only if its
domain matches an authorized entry exactly or as a registrable-domain suffix.
"""

from __future__ import annotations

from pathlib import Path

import tldextract
import yaml

_EXTRACT = tldextract.TLDExtract()


class ScopeError(RuntimeError):
    pass


def _registrable(domain: str) -> str:
    ext = _EXTRACT(domain.strip().lower())
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain.strip().lower()


def load_scope(path: str | Path) -> list[str]:
    """Return the list of authorized registrable domains from scope.yaml."""

    p = Path(path)
    if not p.exists():
        raise ScopeError(
            f"scope file not found: {p}. Create it with the org(s) you are "
            f"authorized to enumerate before running."
        )
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    orgs = data.get("authorized") or data.get("orgs") or []
    domains: list[str] = []
    for entry in orgs:
        if isinstance(entry, str):
            domains.append(_registrable(entry))
        elif isinstance(entry, dict) and entry.get("domain"):
            domains.append(_registrable(str(entry["domain"])))
    if not domains:
        raise ScopeError(f"{p} lists no authorized domains under 'authorized:'")
    return domains


def assert_in_scope(domain: str, scope_path: str | Path) -> None:
    """Raise ScopeError unless ``domain`` is covered by scope.yaml."""

    authorized = load_scope(scope_path)
    target = _registrable(domain)
    for allowed in authorized:
        if target == allowed:
            return
    raise ScopeError(
        f"refusing to run: {domain!r} (registrable {target!r}) is not in scope. "
        f"Authorized: {', '.join(authorized)}. Add it to {scope_path} only if you "
        f"are authorized to test it."
    )
