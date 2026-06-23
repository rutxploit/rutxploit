"""Triage & Report — results.json (machine) + report.html (human).

The HTML is a self-contained triage surface: a sortable table plus a screenshot
grid, EXPOSED rows highlighted and GATED rows muted. EXPOSED sorts to the top
because that's what you look at first.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding, State

_STATE_RANK = {State.EXPOSED.value: 0, State.GATED.value: 1, State.UNKNOWN.value: 2}


def _confirmed(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.real and not f.error]


def write_json(findings: list[Finding], path: str | Path, *, meta: dict | None = None) -> Path:
    path = Path(path)
    confirmed = _confirmed(findings)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "meta": meta or {},
        "summary": {
            "total_probed": len(findings),
            "confirmed": len(confirmed),
            "exposed": sum(1 for f in confirmed if f.state == State.EXPOSED.value),
            "gated": sum(1 for f in confirmed if f.state == State.GATED.value),
            "errors": sum(1 for f in findings if f.error),
        },
        "findings": [f.to_dict() for f in confirmed],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _sorted_for_report(findings: list[Finding]) -> list[Finding]:
    return sorted(
        _confirmed(findings),
        key=lambda f: (_STATE_RANK.get(f.state, 9), f.platform, f.url),
    )


def _row(f: Finding) -> str:
    cls = {"EXPOSED": "exposed", "GATED": "gated"}.get(f.state, "unknown")
    shot = (f'<a href="screenshots/{html.escape(f.screenshot)}" target="_blank">view</a>'
            if f.screenshot else "")
    return (
        f'<tr class="{cls}" data-rank="{_STATE_RANK.get(f.state, 9)}">'
        f'<td><span class="badge {cls}">{html.escape(f.state)}</span></td>'
        f'<td>{html.escape(f.platform)}</td>'
        f'<td>{f.status if f.status is not None else ""}</td>'
        f'<td><a href="{html.escape(f.url)}" target="_blank" rel="noopener noreferrer">'
        f'{html.escape(f.url)}</a></td>'
        f'<td>{html.escape(f.title)}</td>'
        f'<td>{html.escape(f.server)}</td>'
        f'<td>{shot}</td>'
        f'</tr>'
    )


def _grid_card(f: Finding) -> str:
    if not f.screenshot:
        return ""
    cls = {"EXPOSED": "exposed", "GATED": "gated"}.get(f.state, "unknown")
    return (
        f'<figure class="card {cls}">'
        f'<a href="{html.escape(f.url)}" target="_blank" rel="noopener noreferrer">'
        f'<img loading="lazy" src="screenshots/{html.escape(f.screenshot)}" alt=""></a>'
        f'<figcaption><span class="badge {cls}">{html.escape(f.state)}</span> '
        f'{html.escape(f.platform)}<br><small>{html.escape(f.url)}</small></figcaption>'
        f'</figure>'
    )


def write_html(findings: list[Finding], path: str | Path, *, meta: dict | None = None) -> Path:
    path = Path(path)
    rows = _sorted_for_report(findings)
    confirmed = len(rows)
    exposed = sum(1 for f in rows if f.state == State.EXPOSED.value)
    gated = sum(1 for f in rows if f.state == State.GATED.value)
    meta = meta or {}

    table_rows = "\n".join(_row(f) for f in rows) or (
        '<tr><td colspan="7">No confirmed tenants.</td></tr>'
    )
    grid = "\n".join(c for c in (_grid_card(f) for f in rows) if c)
    grid_section = (
        f'<h2>Screenshot grid</h2><div class="grid">{grid}</div>' if grid else ""
    )
    scope = html.escape(", ".join(meta.get("scope", [])) or "—")

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SaaS Tenant Enumeration — Report</title>
<style>
 :root {{ color-scheme: light dark; }}
 body {{ font: 14px/1.5 system-ui, sans-serif; margin: 0; padding: 2rem;
        background: #0f1115; color: #e6e6e6; }}
 h1 {{ margin: 0 0 .25rem; }}
 .meta {{ color: #9aa4b2; margin-bottom: 1.5rem; }}
 .stats {{ display: flex; gap: 1rem; margin: 1rem 0 2rem; flex-wrap: wrap; }}
 .stat {{ background: #171a21; border: 1px solid #262b36; border-radius: 8px;
         padding: .75rem 1.25rem; }}
 .stat b {{ font-size: 1.6rem; display: block; }}
 table {{ border-collapse: collapse; width: 100%; margin-bottom: 2.5rem; }}
 th, td {{ text-align: left; padding: .5rem .6rem; border-bottom: 1px solid #262b36;
          vertical-align: top; word-break: break-word; }}
 th {{ cursor: pointer; user-select: none; position: sticky; top: 0;
       background: #11141a; }}
 tr.exposed {{ background: rgba(220, 70, 70, .12); }}
 tr.gated {{ opacity: .6; }}
 .badge {{ font-size: .72rem; font-weight: 700; padding: .1rem .45rem;
          border-radius: 999px; }}
 .badge.exposed {{ background: #c0392b; color: #fff; }}
 .badge.gated {{ background: #4b525e; color: #fff; }}
 .badge.unknown {{ background: #6b5b95; color: #fff; }}
 a {{ color: #6ab0ff; }}
 .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
         gap: 1rem; }}
 .card {{ margin: 0; background: #171a21; border: 1px solid #262b36;
         border-radius: 8px; overflow: hidden; }}
 .card.exposed {{ border-color: #c0392b; }}
 .card img {{ width: 100%; height: 170px; object-fit: cover; object-position: top;
             display: block; }}
 .card figcaption {{ padding: .5rem .6rem; font-size: .8rem; }}
 small {{ color: #9aa4b2; word-break: break-all; }}
</style></head><body>
<h1>SaaS Tenant Enumeration</h1>
<div class="meta">Generated {html.escape(datetime.now(timezone.utc).isoformat())}
 &nbsp;·&nbsp; scope: {scope}</div>
<div class="stats">
 <div class="stat"><b>{confirmed}</b>confirmed tenants</div>
 <div class="stat"><b style="color:#e07b7b">{exposed}</b>EXPOSED</div>
 <div class="stat"><b>{gated}</b>GATED</div>
</div>
<p><strong>EXPOSED</strong> = reachable without auth (potential misconfiguration, triage manually).
 <strong>GATED</strong> = tenant exists but is correctly auth-gated (recon, not a vuln).
 This tool is read-only: it confirms existence/accessibility and never authenticates.</p>
<table id="t"><thead><tr>
 <th>State</th><th>Platform</th><th>Status</th><th>URL</th><th>Title</th>
 <th>Server</th><th>Shot</th>
</tr></thead><tbody>
{table_rows}
</tbody></table>
{grid_section}
<script>
 // Click a header to sort that column (rank-aware for the State column).
 const table = document.getElementById('t');
 table.querySelectorAll('th').forEach((th, i) => th.addEventListener('click', () => {{
   const rows = [...table.tBodies[0].rows];
   const dir = th.dataset.dir = th.dataset.dir === 'asc' ? 'desc' : 'asc';
   rows.sort((a, b) => {{
     let x = a.cells[i].innerText, y = b.cells[i].innerText;
     if (i === 0) {{ x = a.dataset.rank; y = b.dataset.rank; }}
     const n = parseFloat(x) - parseFloat(y);
     const cmp = isNaN(n) ? x.localeCompare(y) : n;
     return dir === 'asc' ? cmp : -cmp;
   }});
   rows.forEach(r => table.tBodies[0].appendChild(r));
 }}));
</script>
</body></html>"""
    path.write_text(doc, encoding="utf-8")
    return path
