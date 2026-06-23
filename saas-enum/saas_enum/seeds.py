"""Seed Engine — domain/name -> high-quality seed words.

Strips a domain to its registrable name with the public-suffix list, folds in
user-supplied aliases, and (optionally) mines Certificate Transparency logs to
learn the org's *real* naming conventions. CT enrichment is passive and
legitimate — CT logs are public infrastructure.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Iterable

import httpx
import tldextract

# A module-level extractor avoids re-downloading the suffix list per call.
_EXTRACT = tldextract.TLDExtract()

_LABEL = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*")
_GENERIC = {
    "www", "mail", "smtp", "imap", "pop", "ns1", "ns2", "vpn", "remote",
    "autodiscover", "cpanel", "webmail", "ftp", "cdn", "static", "assets",
}


def registrable_name(domain: str) -> str:
    """``acme.co.uk`` -> ``acme`` (the registrable label, not the TLD)."""

    ext = _EXTRACT(domain.strip().lower())
    return ext.domain or domain.strip().lower()


def _split_tokens(label: str) -> list[str]:
    """Break ``acme-prod`` / ``acme_eu1`` into base tokens for seeding."""
    return [t for t in re.split(r"[-_]", label) if t]


async def ct_subdomains(domain: str, *, timeout: float = 20.0) -> list[str]:
    """Query crt.sh for ``%.domain`` and return observed subdomain labels.

    Best-effort: any network/parse failure yields an empty list rather than
    aborting the run. CT is enrichment, not a hard dependency.
    """

    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    labels: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, params=params)
            resp.raise_for_status()
            rows = resp.json()
    except Exception:
        return []

    for row in rows if isinstance(rows, list) else []:
        name = str(row.get("name_value", ""))
        for entry in name.splitlines():
            entry = entry.strip().lower().lstrip("*.")
            if not entry.endswith(domain.lower()):
                continue
            prefix = entry[: -len(domain)].rstrip(".")
            for part in prefix.split("."):
                if _LABEL.fullmatch(part) and part not in _GENERIC:
                    labels.add(part)
    return sorted(labels)


async def build_seeds(
    domain: str,
    *,
    aliases: Iterable[str] = (),
    enrich_ct: bool = False,
    max_ct_seeds: int = 15,
) -> list[str]:
    """Produce an ordered, deduplicated seed list for ``domain``.

    Order of precedence: registrable name, then user aliases, then the most
    common token patterns observed in CT logs (when enrichment is enabled).
    """

    seeds: list[str] = []
    seen: set[str] = set()

    def add(word: str) -> None:
        w = word.strip().lower()
        if w and w not in seen:
            seen.add(w)
            seeds.append(w)

    base = registrable_name(domain)
    add(base)
    for alias in aliases:
        for tok in _split_tokens(re.sub(r"[^a-z0-9_-]", "", alias.lower())):
            add(tok)
        add(re.sub(r"[^a-z0-9]", "", alias.lower()))

    if enrich_ct:
        observed = await ct_subdomains(base if "." not in domain else domain)
        token_counts: Counter[str] = Counter()
        for label in observed:
            for tok in _split_tokens(label):
                if tok != base and len(tok) > 1:
                    token_counts[tok] += 1
            token_counts[label] += 1
        for tok, _ in token_counts.most_common(max_ct_seeds):
            add(tok)

    return seeds
