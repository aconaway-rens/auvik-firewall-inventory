# auvik-firewall-inventory

Pull firewall inventory from the [Auvik](https://www.auvik.com/) API and write a
CSV summary. Built for MSP / multi-tenant Auvik accounts — filter by tenant,
vendor, and model.

## What it does

`pull_auvik_firewalls.py` queries the Auvik `inventory/device/info` API for
`firewall`-type devices across your tenants, follows JSON:API pagination, and
writes a CSV: tenant, device name, vendor, model, IPs, serial, firmware /
software version, online status, last seen, and device ID.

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
   Edit `.env` — set `AUVIK_USER`, `AUVIK_KEY`, `AUVIK_CLUSTER`.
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
| `--out` | output CSV path |
| `--list-tenants` | print the tenant tree and exit |

Output defaults to `auvik_firewalls.csv`, or `auvik_firewalls_<filter>.csv` when
filtered. Generated CSVs are gitignored.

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
