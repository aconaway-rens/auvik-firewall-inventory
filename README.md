# auvik-firewall-inventory

Pull firewall inventory from the [Auvik](https://www.auvik.com/) API and produce
a self-contained **HTML review report** — inventory, EoL flags, and critical CVE
detail (with mitigation links) in a single file. Built for MSP / multi-tenant
Auvik accounts; filter by tenant, vendor, and model.

## What it does

`pull_auvik_firewalls.py` queries the Auvik `inventory/device/info` API for
`firewall`-type devices across your tenants, follows JSON:API pagination, and
writes a standalone HTML report (inline CSS, no external assets):

- **Summary cards** — counts of devices nearing EoL and devices exposed to
  critical CVEs.
- **Inventory table** — tenant, device, vendor, model, serial, software, plus
  colour-coded HW/SW EoL cells (red ≤ 90 days / orange ≤ 365 / green beyond)
  and per-device CVE chips that anchor-link into the detail section.
- **Critical CVE cards** — one per unique CVE affecting your fleet, linking to
  the NVD detail page and listing every NVD reference with its tags
  (Mitigation, Vendor Advisory, Patch, etc.), plus the description and the
  affected devices. For CVEs that reference a Palo Alto PSIRT advisory, the
  card also embeds the vendor's "Workarounds and Mitigations" prose so it's
  readable without clicking out.

Sources:

- **Hardware EoL** — `data/hardware_eol.json` (hand-curated; edit to add
  models / vendors).
- **Software EoL** — [endoflife.date](https://endoflife.date) for PAN-OS,
  FortiOS, JunOS, SonicOS; cached locally for 7 days.
- **Critical CVEs** — NVD `cves/2.0` filtered to CVSS v3.1 ≥ 9.0, matched
  against the running version with `virtualMatchString`; cached for 1 day.
- **Workaround prose** — for any CVE that lists a
  `security.paloaltonetworks.com` URL in its NVD references, the script
  fetches that PSIRT page and extracts the "Workarounds and Mitigations"
  section verbatim; cached for 30 days. Other vendors fall back to the
  reference links only.

Unknown vendor/model/version combinations are rendered as `—` rather than
guessing.

## Requirements

- Python 3 — standard library only, no third-party packages
- An Auvik user with API access (key from **Admin → Integrations → API**)

> **python.org Python on macOS:** if you hit `ssl.SSLCertVerificationError`, that
> build shipped without a CA bundle. Run the bundled
> `/Applications/Python 3.x/Install Certificates.command` once to fix it.

## Setup

1. Copy the env template and fill in your Auvik credentials:
   ```
   cp .env.example .env
   ```
   Edit `.env` — set `AUVIK_USER`, `AUVIK_KEY`, `AUVIK_CLUSTER`. Optionally set
   `NVD_API_KEY` ([free, 1-minute signup](https://nvd.nist.gov/developers/request-an-api-key))
   to lift the CVE-lookup throttle from ~6s/call to ~0.6s/call.
   `.env` is gitignored; never commit it.
2. (Optional) create a virtualenv:
   ```
   python3 -m venv .venv && source .venv/bin/activate
   ```

## Usage

```
# every tenant
python3 pull_auvik_firewalls.py

# show the tenant hierarchy (rollups + clients)
python3 pull_auvik_firewalls.py --list-tenants

# filter by tenant — names, IDs, or glob patterns (quote globs!)
python3 pull_auvik_firewalls.py --tenant redeyeinternal
python3 pull_auvik_firewalls.py --tenant 'southwell*'

# filter by vendor / model (glob, case-insensitive)
python3 pull_auvik_firewalls.py --vendor 'Palo*'
python3 pull_auvik_firewalls.py --vendor Fortinet --model 'FortiGate*'

# exclude vendors / models
python3 pull_auvik_firewalls.py --exclude-vendor 'Palo*'

# combine — all filters AND together
python3 pull_auvik_firewalls.py --tenant 'southwell*' --exclude-vendor WatchGuard
```

| Flag | Purpose |
|------|---------|
| `--tenant` | comma-separated tenant names, IDs, or globs |
| `--vendor` / `--model` | keep only matching devices (glob) |
| `--exclude-vendor` / `--exclude-model` | drop matching devices (glob) |
| `--out` | full output HTML path |
| `--out-dir` | folder to drop the auto-named HTML report into (created if missing) |
| `--list-tenants` | print the tenant tree and exit |
| `--no-enrich` | skip EoL + CVE enrichment (fastest, offline-safe) |
| `--no-eol` / `--no-cve` | skip just one enrichment leg |
| `--no-workarounds` | skip the per-CVE vendor PSIRT page fetch |
| `--refresh-cache` | ignore cache TTLs and refetch endoflife.date / NVD |

Output defaults to `auvik_firewalls.html`, or `auvik_firewalls_<filter>.html`
when filtered. Open the file in any browser. Generated reports are gitignored.

> **Quote glob patterns** (`'southwell*'`) so the shell doesn't expand them.

## Notes

- **Device configs are not available via the Auvik API.** The
  `inventory/configuration` endpoint exposes only backup metadata
  (`backupTime`, `isRunning`), not config text. Export configs from the Auvik
  UI if you need them.
- Vendor / model filtering is **client-side** (applied after the fetch), which
  is why glob patterns work where the API's exact-match filters would not.
- Matching a `multiClient` (rollup) tenant pulls in every child tenant beneath
  it — run `--list-tenants` to see the hierarchy.

## Enrichment data

- **Hardware EoL** lives in [`data/hardware_eol.json`](data/hardware_eol.json),
  keyed by Auvik `vendorName` → `makeModel`. To add coverage, append entries
  in the same shape; missing models simply leave the cells blank. Newer
  models without a published EoL (e.g. PA-440/450/460 at the time of writing)
  are intentionally omitted.
- **Cache** lives at `.cache/eol/`, `.cache/cve/`, and `.cache/workarounds/`;
  safe to delete any time (or use `--refresh-cache`).
- **Adding vendors to the workaround scraper** — `enrich.workarounds_for()`
  currently only fires when a `security.paloaltonetworks.com` URL is in a
  CVE's NVD references. To support another vendor, add a branch that fetches
  their PSIRT page and reuse `_extract_html_section()` with the heading text
  used on those pages (e.g. Fortinet uses "Solutions").
- **NVD queries** use `virtualMatchString`, which matches the running version
  against vulnerability ranges (not just exact-CPE rows) — so PAN-OS
  11.1.10-h10 still picks up CVEs declared against "all 11.1 < 11.1.12".
