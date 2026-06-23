"""Typer entrypoint — wires the six stages into one scan command.

  scope check -> seeds -> permute -> resolve (DNS+HTTP) -> classify
              -> screenshot -> JSON + HTML report

Resilience baked in here: a JSON-lines checkpoint flushed as findings land
(``--resume`` skips done URLs), structured logging to file, and a graceful
Ctrl-C that still writes a partial report.
"""

from __future__ import annotations

import asyncio
import json
import logging
import signal
from pathlib import Path

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from . import __version__
from .models import Finding, State
from .permute import load_transforms, permute
from .registry import load_registry
from .report import write_html, write_json
from .resolve import ResolveConfig, Resolver
from .scope import ScopeError, assert_in_scope
from .screenshot import capture_all
from .seeds import build_seeds

app = typer.Typer(add_completion=False, help="SaaS tenant enumeration (read-only recon).")
console = Console()
log = logging.getLogger("saas_enum")

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent


def _setup_logging(verbose: bool, log_file: Path | None) -> None:
    handlers: list[logging.Handler] = [
        RichHandler(console=console, show_path=False, rich_tracebacks=True)
    ]
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        handlers.append(fh)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        handlers=handlers,
        force=True,
    )
    # Quiet chatty third-party loggers unless the user asked for verbose — one
    # INFO line per HTTP request drowns the live findings otherwise.
    if not verbose:
        for noisy in ("httpx", "httpcore", "hpack", "asyncio"):
            logging.getLogger(noisy).setLevel(logging.WARNING)


class _Checkpoint:
    """Append-only JSON-lines log of completed findings for --resume."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None
        self.done_urls: set[str] = set()

    def load(self) -> list[Finding]:
        prior: list[Finding] = []
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    prior.append(Finding(**data))
                    self.done_urls.add(data.get("url", ""))
                except Exception:
                    continue
        return prior

    def open(self) -> None:
        self._fh = self.path.open("a", encoding="utf-8")

    def record(self, finding: Finding) -> None:
        if self._fh is None:
            return
        self._fh.write(json.dumps(finding.to_dict()) + "\n")
        self._fh.flush()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


@app.command()
def scan(
    domain: str = typer.Argument(..., help="Target domain, e.g. acme.com"),
    alias: list[str] = typer.Option([], "--alias", "-a", help="Extra seed alias (repeatable)."),
    scope_file: Path = typer.Option(_ROOT / "scope.yaml", "--scope", help="Authorized-orgs allow-list."),
    registry_dir: Path = typer.Option(_ROOT / "registry", "--registry", help="Registry directory."),
    transforms_file: Path = typer.Option(_ROOT / "wordlists" / "transforms.yaml", "--transforms"),
    out_dir: Path = typer.Option(Path("./output"), "--out", "-o", help="Output directory."),
    enrich_ct: bool = typer.Option(False, "--ct", help="Enrich seeds from Certificate Transparency."),
    screenshots: bool = typer.Option(False, "--screenshots", help="Capture Playwright triage shots."),
    concurrency: int = typer.Option(200, "--concurrency", help="Global in-flight cap."),
    per_host: int = typer.Option(5, "--per-host", help="Per-vendor-host concurrency cap."),
    timeout: float = typer.Option(10.0, "--timeout", help="Per-request timeout (s)."),
    skip_dns: bool = typer.Option(False, "--skip-dns", help="Skip DNS pre-filter (slower)."),
    resume: bool = typer.Option(False, "--resume", help="Skip URLs already in the checkpoint."),
    max_candidates: int = typer.Option(5000, "--max-candidates"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Enumerate the SaaS footprint of an authorized organization."""

    out_dir.mkdir(parents=True, exist_ok=True)
    _setup_logging(verbose, out_dir / "scan.log")

    # 0. Scope gate — refuse anything not explicitly authorized.
    try:
        assert_in_scope(domain, scope_file)
    except ScopeError as exc:
        console.print(f"[bold red]Scope check failed:[/] {exc}")
        raise typer.Exit(code=2)

    try:
        platforms = load_registry(registry_dir)
    except Exception as exc:
        console.print(f"[bold red]Registry error:[/] {exc}")
        raise typer.Exit(code=2)
    console.print(f"[green]Loaded {len(platforms)} platforms[/] from {registry_dir}")

    # 1+2. Seeds -> permutations.
    seeds = asyncio.run(build_seeds(domain, aliases=alias, enrich_ct=enrich_ct))
    console.print(f"[green]Seeds:[/] {', '.join(seeds)}")
    transforms = load_transforms(transforms_file)
    candidates = permute(seeds, transforms, max_candidates=max_candidates)
    console.print(f"[green]Candidates:[/] {len(candidates)} "
                  f"(× {len(platforms)} platforms)")

    # Resume support.
    checkpoint = _Checkpoint(out_dir / "checkpoint.jsonl")
    prior = checkpoint.load() if resume else []
    if resume and prior:
        console.print(f"[yellow]Resuming:[/] {len(prior)} prior findings, "
                      f"{len(checkpoint.done_urls)} URLs already done")

    cfg = ResolveConfig(
        global_concurrency=concurrency, per_host_concurrency=per_host,
        timeout=timeout, skip_dns=skip_dns,
    )
    resolver = Resolver(cfg)
    if resume:
        resolver._seen_urls.update(checkpoint.done_urls)  # skip done work
    checkpoint.open()

    findings: list[Finding] = list(prior)
    confirmed_live = 0

    def on_finding(f: Finding) -> None:
        nonlocal confirmed_live
        checkpoint.record(f)
        if f.real:
            confirmed_live += 1
            tag = "[red]EXPOSED[/]" if f.state == State.EXPOSED.value else "[yellow]GATED[/]"
            console.print(f"  {tag} {f.platform}  {f.url}  ({f.status})")

    async def _drive() -> None:
        new = await resolver.run(candidates, platforms, on_finding=on_finding)
        findings.extend(new)

    # Graceful shutdown: Ctrl-C cancels in-flight work, then we still report.
    interrupted = False
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        main_task = loop.create_task(_drive())

        def _handle_sigint() -> None:
            nonlocal interrupted
            interrupted = True
            main_task.cancel()

        try:
            loop.add_signal_handler(signal.SIGINT, _handle_sigint)
        except (NotImplementedError, RuntimeError):
            pass  # e.g. Windows / non-main thread — fall back to KeyboardInterrupt

        try:
            loop.run_until_complete(main_task)
        except (asyncio.CancelledError, KeyboardInterrupt):
            interrupted = True
            console.print("\n[yellow]Interrupted — writing partial report…[/]")
        finally:
            loop.close()
    finally:
        checkpoint.close()

    # 6. Screenshots + report.
    if screenshots and findings:
        console.print("[green]Capturing screenshots…[/]")
        n = asyncio.run(capture_all(findings, out_dir / "screenshots"))
        console.print(f"[green]Captured {n} screenshots[/]")

    meta = {
        "version": __version__,
        "domain": domain,
        "seeds": seeds,
        "platforms": len(platforms),
        "candidates": len(candidates),
        "interrupted": interrupted,
        "scope": [domain],
    }
    json_path = write_json(findings, out_dir / "results.json", meta=meta)
    html_path = write_html(findings, out_dir / "report.html", meta=meta)

    _print_summary(findings)
    console.print(f"\n[bold green]Done.[/] {json_path}  |  {html_path}")
    if interrupted:
        raise typer.Exit(code=130)


def _print_summary(findings: list[Finding]) -> None:
    confirmed = [f for f in findings if f.real and not f.error]
    exposed = [f for f in confirmed if f.state == State.EXPOSED.value]
    gated = [f for f in confirmed if f.state == State.GATED.value]
    errors = sum(1 for f in findings if f.error)

    table = Table(title="Scan summary", show_header=True, header_style="bold")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    table.add_row("URLs probed", str(len(findings)))
    table.add_row("Confirmed tenants", str(len(confirmed)))
    table.add_row("[red]EXPOSED[/]", str(len(exposed)))
    table.add_row("[yellow]GATED[/]", str(len(gated)))
    table.add_row("Errors", str(errors))
    console.print(table)


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"saas-enum {__version__}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
