"""Triage screenshots via headless Playwright.

A screenshot grid is where Aquatone's value lives: with 60 live hits you spot
the misconfigured one in seconds. Playwright is an optional dependency — when
it (or its browser) isn't installed, screenshotting degrades to a no-op so the
core scan still produces JSON/HTML.
"""

from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path

from .models import Finding

log = logging.getLogger("saas_enum.screenshot")


def _slug(url: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", url.lower()).strip("_")[:120] or "shot"


async def capture_all(
    findings: list[Finding],
    out_dir: str | Path,
    *,
    concurrency: int = 4,
    timeout_ms: int = 15000,
    only_real: bool = True,
) -> int:
    """Screenshot confirmed tenants into ``out_dir``. Returns count captured.

    Sets each finding's ``screenshot`` to a path relative to ``out_dir`` so the
    HTML report can embed it. Never raises — a missing browser just means zero
    shots and a logged hint.
    """

    try:
        from playwright.async_api import async_playwright  # type: ignore
    except Exception:
        log.warning("playwright not installed — skipping screenshots "
                    "(`pip install playwright && playwright install chromium`)")
        return 0

    targets = [f for f in findings if (f.real or not only_real) and not f.error]
    if not targets:
        return 0

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sem = asyncio.Semaphore(concurrency)
    captured = 0

    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)

            async def shot(finding: Finding) -> None:
                nonlocal captured
                async with sem:
                    page = await browser.new_page()
                    try:
                        await page.goto(finding.url, timeout=timeout_ms,
                                        wait_until="domcontentloaded")
                        fname = f"{_slug(finding.url)}.png"
                        await page.screenshot(path=str(out_dir / fname), full_page=False)
                        finding.screenshot = fname
                        captured += 1
                    except Exception as exc:
                        log.debug("screenshot failed %s: %s", finding.url, exc)
                    finally:
                        await page.close()

            await asyncio.gather(*(shot(f) for f in targets))
            await browser.close()
    except Exception as exc:
        log.warning("screenshot subsystem error: %s", exc)

    return captured
