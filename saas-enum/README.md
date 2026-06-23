# saas-enum

> Given an organization's domain, discover every third-party SaaS platform that org
> has a tenant on (`acme.looker.com`, `acme.atlassian.net`, `acme.zendesk.com`, …),
> confirm which tenants are live, and flag the ones that are publicly accessible for
> manual triage.

Same category as [`cloud_enum`](https://github.com/initstring/cloud_enum) and
[Aquatone](https://github.com/michenriksen/aquatone): **discovery, not exploitation.**
It maps an organization's external SaaS footprint so you can find misconfigurations
that are the org's responsibility — and therefore in-scope on most bug-bounty programs.

## The one line that matters

When this tool flags an `EXPOSED` Confluence space, an open bucket, or a public
dashboard, the finding is *"this exists and is reachable without auth — here's the URL
and a screenshot."* **You report that.** You do not log in, you do not read the internal
data, you do not pull files. The tool is built so it literally can't cross that line:
there are no login functions and no data-pull functions anywhere in the code.

## Design principles (non-negotiable — they're what keep findings valid)

1. **Read-only at the front door.** Detects *existence* and *accessibility* only. Never
   authenticates, never submits credentials, never extracts tenant data.
2. **Polite by default.** Per-host rate limiting and backoff. Concurrency is bounded
   *per vendor host*, not just globally, so you never DoS a single platform.
3. **Scope-gated.** `scope.yaml` lists the org(s) you're authorized to enumerate. The
   tool refuses to run against anything else.
4. **Existence ≠ exposure.** `401`/`403` means the tenant exists but is correctly
   auth-gated → `GATED` (valuable recon, *not* a vuln). A `200` serving content →
   `EXPOSED` (potential misconfiguration). Both recorded, flagged differently.

## Install

```bash
cd saas-enum
python -m venv .venv && source .venv/bin/activate
pip install -e .                 # core
pip install -e ".[all]"          # + aiodns (fast DNS) + playwright (screenshots)
playwright install chromium      # only if you want screenshots
```

`aiodns` and `playwright` are optional: without `aiodns` the tool falls back to the
stdlib resolver; without `playwright` it skips screenshots. Core scans always run.

## Usage

```bash
# 1. Authorize the target — the tool refuses anything not in scope.yaml
$EDITOR scope.yaml          # add:  authorized: [ acme.com ]

# 2. Scan
saas-enum scan acme.com

# With aliases (legal name, brands, acquisitions) and CT-log seed enrichment
saas-enum scan acme.com -a "ACME Holdings" -a acmecloud --ct

# Full triage run with screenshots
saas-enum scan acme.com --ct --screenshots -o ./acme-recon

# Tune politeness / scale
saas-enum scan acme.com --concurrency 100 --per-host 3 --timeout 8

# Resume an interrupted run (skips URLs already checked)
saas-enum scan acme.com --resume
```

Outputs land in `./output/` (or `-o`):

| File | Purpose |
|------|---------|
| `results.json` | Full structured data — machine-readable, chainable |
| `report.html`  | Self-contained triage surface: sortable table + screenshot grid, `EXPOSED` highlighted |
| `screenshots/` | Per-tenant PNGs (with `--screenshots`) |
| `checkpoint.jsonl` | Append-only progress log powering `--resume` |
| `scan.log` | Structured run log for unattended scans |

## How it works (six stages)

```
domain → Seed Engine → Permutation → Resolution (DNS→HTTP) → Fingerprint/Classify → Triage/Report
                                            ▲
                                   Platform Registry (registry/*.yaml)
```

1. **Seed Engine** (`seeds.py`) — strips the domain to its registrable name via the
   public-suffix list, folds in your aliases, and optionally mines Certificate
   Transparency (`crt.sh`) to learn the org's real naming conventions. Passive.
2. **Permutation** (`permute.py`) — expands seeds with the data-driven transforms in
   `wordlists/transforms.yaml` (corp suffixes, env/region suffixes, separators, prefixes).
3. **Platform Registry** (`registry/*.yaml`) — the core asset. One YAML entry per SaaS
   provider with its host `patterns`, `tenancy` (subdomain vs path), detection
   `fingerprints`, and `accessibility` rules. **Data, not code** — power scales with it.
4. **Resolution** (`resolve.py`) — async DNS pre-filter (kills ~90% of candidates for the
   price of a UDP packet; path-based platforms skip it), then async HTTP probe with
   two-tier semaphores, retries, and backoff.
5. **Classify** (`fingerprint.py`) — real tenant iff status is valid *and* a positive
   fingerprint hits *and* no negative marker hits; then `EXPOSED` vs `GATED`.
6. **Report** (`report.py`, `screenshot.py`) — `results.json` + `report.html` with an
   Aquatone-style screenshot grid.

### Why `tenancy` and `fingerprints` matter

- **`tenancy`**: not every SaaS is subdomain-per-tenant. Many are path-based
  (`jobs.lever.co/{tenant}`, `calendly.com/{tenant}`, `storage.googleapis.com/{bucket}`).
  The candidate builder branches on it, and path-based platforms skip the DNS stage.
- **`fingerprints`**: wildcard DNS and catch-all parking pages return `200` for
  *anything*. Without a positive signature check you'd report thousands of phantom
  tenants. A negative marker (parking / "available" page) vetoes a match outright.

## The registry

Ships with ~60 hand-verified patterns across BI, helpdesk, dev tools, docs, identity,
comms, CRM/billing, HR, status, project/forms, hosting/PaaS, e-commerce, cloud storage,
and device/IT management. Add one platform = one YAML block:

```yaml
- id: looker
  name: Looker
  category: bi_analytics
  tenancy: subdomain            # subdomain | path | both
  patterns:
    - "https://{tenant}.cloud.looker.com"
  detection:
    method: both                # dns | http | both
    valid_status: [200, 301, 302, 401, 403]
    fingerprints:
      positive: ["Looker", "looker-version"]
      negative: ["domain is available"]
  accessibility:
    exposed_if_status: [200]
    gated_if_status: [401, 403]
  notes: "401/403 = tenant exists, auth required (valid recon, not a vuln)."
```

### Scaling to 400+ honestly

Don't hand-write hundreds of patterns (you'll get many wrong and they'll rot). Bootstrap
from maintained community datasets and normalize into this schema with the included
importer:

```bash
python tools/import_fingerprints.py --can-i-take-over-xyz fingerprints.json \
    --out registry/_imported.yaml
```

Sources: [`can-i-take-over-xyz`](https://github.com/EdOverflow/can-i-take-over-xyz),
Nuclei `http/takeovers/` templates, subjack/Aquatone fingerprint data — then de-dupe and
hand-verify the high-value entries. Your own field-found hosts become the part of the
registry nobody else has.

## Politeness & resilience

- **Two-tier semaphores**: global in-flight cap *and* a per-vendor-host cap.
- **Streaming queue + worker pool**: DNS and HTTP overlap; slow hosts don't stall the run.
- **Retries with capped exponential backoff**; honours `429`/`Retry-After`.
- **Every network task is individually `try/except`ed** — NXDOMAIN, connection reset, TLS
  error, redirect loop, non-UTF-8 body are all recorded and skipped, never fatal. TLS
  verification failures are themselves a recorded signal.
- **Checkpoint/resume** and **graceful Ctrl-C** (drains in-flight work, writes a partial
  report).

## Testing

```bash
pip install -e ".[dev]"
pytest
```

## Legal

Use only against organizations you are explicitly authorized to test (an in-scope
bug-bounty program or a signed engagement). `scope.yaml` enforces this; do not weaken it.
Unauthorized reconnaissance can violate computer-misuse law regardless of how passive it is.

MIT licensed.
