"""Resolution Engine — async DNS pre-check then async HTTP probe.

Cheap check before expensive: a UDP DNS lookup kills ~90% of subdomain
candidates before we ever open a socket. Path-based platforms skip DNS (the
host is fixed) and go straight to HTTP.

Hardening that makes a long run survivable:
  * two-tier semaphores: a global in-flight cap AND a per-host cap so we never
    DoS a single vendor;
  * every task individually ``try/except``ed — one failure is recorded, never
    fatal;
  * capped exponential backoff on transient errors and ``429``/``Retry-After``;
  * TLS verification failure is a *recorded signal*, not a crash.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from dataclasses import dataclass
from typing import Callable

import httpx

from .fingerprint import classify
from .models import Candidate, Finding, Platform, Tenancy

log = logging.getLogger("saas_enum.resolve")

# Optional async resolver. Fall back to the stdlib thread-pool resolver when
# aiodns isn't installed so the tool still runs out of the box.
try:  # pragma: no cover - import shim
    import aiodns  # type: ignore

    _HAVE_AIODNS = True
except Exception:  # pragma: no cover
    _HAVE_AIODNS = False

_BODY_LIMIT = 65536           # ~64 KB: enough to fingerprint, not to waste bandwidth
_TRANSIENT_STATUS = {429, 500, 502, 503, 504}


@dataclass
class ResolveConfig:
    global_concurrency: int = 200
    per_host_concurrency: int = 5
    timeout: float = 10.0
    max_retries: int = 3
    backoff_base: float = 1.0
    user_agent: str = "saas-enum/0.1 (+recon; read-only)"
    skip_dns: bool = False


class _DnsCache:
    """Memoised resolver shared across the run. Concurrency-safe per host."""

    def __init__(self) -> None:
        self._cache: dict[str, bool] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._resolver = aiodns.DNSResolver() if _HAVE_AIODNS else None

    def _lock(self, host: str) -> asyncio.Lock:
        return self._locks.setdefault(host, asyncio.Lock())

    async def resolves(self, host: str) -> bool:
        if host in self._cache:
            return self._cache[host]
        async with self._lock(host):
            if host in self._cache:
                return self._cache[host]
            ok = await self._lookup(host)
            self._cache[host] = ok
            return ok

    async def _lookup(self, host: str) -> bool:
        try:
            if self._resolver is not None:
                try:
                    await self._resolver.query(host, "A")
                    return True
                except aiodns.error.DNSError:
                    # No A record — try AAAA before giving up.
                    try:
                        await self._resolver.query(host, "AAAA")
                        return True
                    except aiodns.error.DNSError:
                        return False
            # stdlib fallback: getaddrinfo in a thread so we don't block the loop
            loop = asyncio.get_running_loop()
            await loop.getaddrinfo(host, None)
            return True
        except Exception as exc:  # NXDOMAIN, timeout, malformed host, …
            log.debug("dns miss %s: %s", host, exc)
            return False


def host_of(url: str) -> str:
    try:
        return httpx.URL(url).host or ""
    except Exception:
        return ""


def build_targets(candidate: Candidate, platform: Platform) -> list[str]:
    """Expand one candidate × platform into concrete URLs (both tenancy types).

    ``pattern.format(tenant=...)`` works uniformly for subdomain and path
    patterns because the placeholder position is baked into the pattern string.
    """

    return [p.format(tenant=candidate.tenant) for p in platform.patterns]


class Resolver:
    def __init__(self, config: ResolveConfig | None = None) -> None:
        self.cfg = config or ResolveConfig()
        self._global = asyncio.Semaphore(self.cfg.global_concurrency)
        self._host_sems: dict[str, asyncio.Semaphore] = {}
        self._dns = _DnsCache()
        self._seen_urls: set[str] = set()

    def _host_sem(self, host: str) -> asyncio.Semaphore:
        return self._host_sems.setdefault(host, asyncio.Semaphore(self.cfg.per_host_concurrency))

    async def _fetch(self, client: httpx.AsyncClient, url: str, platform: Platform) -> Finding:
        """One HTTP probe with retry/backoff. Always returns a Finding."""

        host = host_of(url)
        last_error = ""
        tls_error = False

        for attempt in range(self.cfg.max_retries):
            try:
                async with self._global, self._host_sem(host):
                    resp = await client.get(url, follow_redirects=True)
            except (ssl.SSLError, httpx.ConnectError) as exc:
                # TLS problems are themselves interesting — record, don't crash.
                if isinstance(exc, ssl.SSLError) or "certificate" in str(exc).lower():
                    tls_error = True
                last_error = type(exc).__name__
                await self._sleep_backoff(attempt)
                continue
            except (httpx.TimeoutException, httpx.RemoteProtocolError,
                    httpx.ReadError, httpx.WriteError, httpx.PoolTimeout) as exc:
                last_error = type(exc).__name__
                await self._sleep_backoff(attempt)
                continue
            except Exception as exc:  # never let one URL kill the run
                log.debug("probe error %s: %s", url, exc)
                return Finding(url=url, platform=platform.id, error=type(exc).__name__)

            # Honour 429 / 5xx with Retry-After before giving up the attempt.
            if resp.status_code in _TRANSIENT_STATUS and attempt < self.cfg.max_retries - 1:
                await self._sleep_retry_after(resp, attempt)
                last_error = f"transient_{resp.status_code}"
                continue

            return self._finalise(url, platform, resp)

        return Finding(url=url, platform=platform.id, error=last_error or "max_retries",
                       tls_error=tls_error)

    def _finalise(self, url: str, platform: Platform, resp: httpx.Response) -> Finding:
        try:
            body = resp.text[:_BODY_LIMIT]
        except Exception:
            # Non-UTF-8 / garbage body: salvage what we can from raw bytes.
            body = resp.content[:_BODY_LIMIT].decode("utf-8", "replace")
        finding = classify(url, platform, resp.status_code, dict(resp.headers), body)
        if resp.history:
            finding.redirected_to = str(resp.url)
        return finding

    async def _sleep_backoff(self, attempt: int) -> None:
        await asyncio.sleep(self.cfg.backoff_base * (2 ** attempt))

    async def _sleep_retry_after(self, resp: httpx.Response, attempt: int) -> None:
        retry_after = resp.headers.get("retry-after")
        delay = self.cfg.backoff_base * (2 ** attempt)
        if retry_after:
            try:
                delay = max(delay, float(retry_after))
            except ValueError:
                pass  # HTTP-date form — fall back to computed backoff
        await asyncio.sleep(min(delay, 60.0))

    async def _should_probe(self, url: str, platform: Platform) -> bool:
        """DNS pre-filter. Path-based hosts and skip_dns go straight through."""

        if url in self._seen_urls:
            return False
        self._seen_urls.add(url)

        if self.cfg.skip_dns:
            return True
        # Path tenancy => fixed host; resolving it tells us nothing useful.
        if platform.tenancy == Tenancy.PATH:
            return True
        host = host_of(url)
        if not host:
            return False
        return await self._dns.resolves(host)

    async def run(
        self,
        candidates: list[Candidate],
        platforms: list[Platform],
        *,
        on_finding: Callable[[Finding], None] | None = None,
    ) -> list[Finding]:
        """Stream every (candidate × platform × pattern) through the pipeline."""

        queue: asyncio.Queue[tuple[str, Platform]] = asyncio.Queue()
        for platform in platforms:
            for cand in candidates:
                for url in build_targets(cand, platform):
                    queue.put_nowait((url, platform))

        findings: list[Finding] = []
        verify = ssl.create_default_context()

        limits = httpx.Limits(
            max_connections=self.cfg.global_concurrency,
            max_keepalive_connections=self.cfg.global_concurrency,
        )
        headers = {"User-Agent": self.cfg.user_agent}

        async with httpx.AsyncClient(
            http2=True, timeout=self.cfg.timeout, headers=headers,
            limits=limits, verify=verify,
        ) as client:

            async def worker() -> None:
                while True:
                    try:
                        url, platform = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    try:
                        if not await self._should_probe(url, platform):
                            continue
                        finding = await self._fetch(client, url, platform)
                        findings.append(finding)
                        if on_finding is not None:
                            on_finding(finding)
                    except Exception as exc:  # defensive: keep the worker alive
                        log.debug("worker error on %s: %s", url, exc)
                    finally:
                        queue.task_done()

            workers = [asyncio.create_task(worker())
                       for _ in range(self.cfg.global_concurrency)]
            try:
                await asyncio.gather(*workers)
            except asyncio.CancelledError:  # graceful shutdown (Ctrl-C)
                for w in workers:
                    w.cancel()
                raise

        return findings
