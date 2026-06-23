"""Core data structures shared across the pipeline.

Everything here is a plain dataclass so the stages stay loosely coupled: the
permutation engine emits ``Candidate``s, the resolver turns them into
``Finding``s, and the reporter serialises ``Finding``s. No behaviour lives in
these types beyond light serialisation helpers.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Tenancy(str, Enum):
    """How a platform addresses a tenant.

    ``subdomain`` -> ``{tenant}.host``; ``path`` -> ``host/{tenant}``. ``both``
    means the platform exposes patterns of either shape and we should try them
    all (the pattern strings themselves encode the shape).
    """

    SUBDOMAIN = "subdomain"
    PATH = "path"
    BOTH = "both"


class State(str, Enum):
    """Triage state of a confirmed tenant."""

    EXPOSED = "EXPOSED"   # reachable without auth (200) — potential misconfig
    GATED = "GATED"       # exists but auth-gated (401/403) — recon, not a vuln
    UNKNOWN = "UNKNOWN"   # confirmed real, status not mapped to either bucket


@dataclass(frozen=True)
class Fingerprints:
    positive: list[str] = field(default_factory=list)
    negative: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Detection:
    method: str = "both"                       # dns | http | both
    valid_status: list[int] = field(default_factory=lambda: [200, 301, 302, 401, 403])
    fingerprints: Fingerprints = field(default_factory=Fingerprints)


@dataclass(frozen=True)
class Accessibility:
    exposed_if_status: list[int] = field(default_factory=lambda: [200])
    gated_if_status: list[int] = field(default_factory=lambda: [401, 403])


@dataclass(frozen=True)
class Platform:
    """One SaaS provider definition loaded from the registry."""

    id: str
    name: str
    category: str
    tenancy: Tenancy
    patterns: list[str]
    detection: Detection = field(default_factory=Detection)
    accessibility: Accessibility = field(default_factory=Accessibility)
    notes: str = ""

    def is_path_based(self, pattern: str) -> bool:
        """A pattern is path-based when ``{tenant}`` appears after the host."""
        host_part = pattern.split("://", 1)[-1]
        if "/" not in host_part:
            return False
        host, _, rest = host_part.partition("/")
        return "{tenant}" in rest and "{tenant}" not in host


@dataclass(frozen=True)
class Candidate:
    """A tenant string to test against one or more platforms."""

    tenant: str
    source: str = "seed"   # how it was derived, for debugging/audit


@dataclass
class Finding:
    """The result of probing one URL. Always produced — even on error."""

    url: str
    platform: str = ""
    real: bool = False
    state: str = State.UNKNOWN.value
    status: int | None = None
    title: str = ""
    server: str = ""
    matched_fingerprint: str = ""
    tls_error: bool = False
    redirected_to: str = ""
    error: str = ""
    screenshot: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
