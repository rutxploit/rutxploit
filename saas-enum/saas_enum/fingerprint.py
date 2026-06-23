"""Fingerprint / Classify — decide real-vs-fake and exposed-vs-gated.

Fingerprints are what keep findings honest. Wildcard DNS and catch-all parking
pages return ``200`` for *anything*; without a positive signature match you'd
report thousands of phantom tenants. A negative marker (parking / "available"
page) vetoes a match outright.
"""

from __future__ import annotations

import re

from .models import Accessibility, Detection, Finding, Platform, State

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def extract_title(body: str) -> str:
    m = _TITLE.search(body or "")
    if not m:
        return ""
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    return title[:200]


def _haystack(headers: dict, body: str) -> str:
    header_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
    return f"{body or ''}\n{header_blob}".lower()


def classify(
    url: str,
    platform: Platform,
    status: int | None,
    headers: dict,
    body: str,
) -> Finding:
    """Map one HTTP response onto a ``Finding``.

    Real iff: status is in ``valid_status`` AND a positive fingerprint hits AND
    no negative fingerprint hits. Then exposed/gated is driven purely by the
    platform's accessibility status buckets.
    """

    det: Detection = platform.detection
    acc: Accessibility = platform.accessibility
    haystack = _haystack(headers, body)
    server = str((headers or {}).get("server", ""))

    base = Finding(
        url=url,
        platform=platform.id,
        status=status,
        title=extract_title(body),
        server=server,
    )

    # Negative markers veto everything — a parking page is never a tenant.
    for neg in det.fingerprints.negative:
        if neg.lower() in haystack:
            base.real = False
            base.matched_fingerprint = f"negative:{neg}"
            return base

    status_ok = status in det.valid_status if status is not None else False
    matched = next((p for p in det.fingerprints.positive if p.lower() in haystack), None)

    # When a platform ships no positive fingerprints, a valid status alone is
    # the best signal we have — record it as real but flag the weak evidence.
    if det.fingerprints.positive:
        real = status_ok and matched is not None
    else:
        real = status_ok
        matched = "status-only" if real else None

    base.real = real
    if not real:
        return base

    base.matched_fingerprint = matched or ""
    if status in acc.exposed_if_status:
        base.state = State.EXPOSED.value
    elif status in acc.gated_if_status:
        base.state = State.GATED.value
    else:
        base.state = State.UNKNOWN.value
    return base
