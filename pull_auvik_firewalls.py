#!/usr/bin/env python3
"""Pull firewall inventory from the Auvik API and write a CSV summary.

Reads credentials from .env (AUVIK_USER, AUVIK_KEY, AUVIK_CLUSTER) in this
directory. Optionally filters the pull to one or more Auvik tenants.

Usage:
  python3 pull_auvik_firewalls.py                        # all tenants
  python3 pull_auvik_firewalls.py --tenant redeyeinternal
  python3 pull_auvik_firewalls.py --tenant redeye,frontier --out fw.csv
  python3 pull_auvik_firewalls.py --tenant 'southwell*'  # glob (quote it!)
  python3 pull_auvik_firewalls.py --vendor 'Palo*'       # filter by vendor
  python3 pull_auvik_firewalls.py --vendor Fortinet --model 'FortiGate*'
  python3 pull_auvik_firewalls.py --exclude-vendor 'Palo*'  # drop a vendor
  python3 pull_auvik_firewalls.py --list-tenants         # show tenant tree
"""
import argparse
import base64
import csv
import fnmatch
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import namedtuple

HERE = os.path.dirname(os.path.abspath(__file__))
_SSL = ssl.create_default_context()

Tenant = namedtuple("Tenant", "id name type parent")


def load_env(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


env = load_env(os.path.join(HERE, ".env"))
BASE = f"https://auvikapi.{env['AUVIK_CLUSTER']}.my.auvik.com/v1"
_AUTH = base64.b64encode(f"{env['AUVIK_USER']}:{env['AUVIK_KEY']}".encode()).decode()


def get(url):
    """Fetch one JSON:API page over HTTPS with TLS verification."""
    req = urllib.request.Request(url, headers={"Authorization": f"Basic {_AUTH}"})
    try:
        with urllib.request.urlopen(req, context=_SSL) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} for {url}\n{e.read().decode(errors='replace')}")
    except urllib.error.URLError as e:
        sys.exit(f"connection failed for {url}: {e.reason}")


def get_all(url):
    """Follow JSON:API pagination; return the combined data list."""
    items = []
    while url:
        d = get(url)
        items.extend(d.get("data", []))
        url = d.get("links", {}).get("next")
    return items


def fetch_tenants():
    """Return a Tenant(id, name, type, parent) for every visible tenant."""
    out = []
    for t in get_all(f"{BASE}/tenants"):
        a = t.get("attributes", {})
        rel = t.get("relationships", {})
        parent = ((rel.get("parent") or {}).get("data") or {}).get("id")
        out.append(Tenant(t["id"], a.get("domainPrefix", ""),
                           a.get("tenantType", ""), parent))
    return out


def resolve_tenants(selectors, tenants):
    """Map names, IDs, or glob patterns (e.g. 'southwell*') to tenant IDs.

    A selector containing a wildcard character (* ? [) is matched against
    tenant names case-insensitively; anything else is treated as an exact
    ID or name. Exits on any selector that matches nothing. Returned IDs
    are de-duplicated with order preserved.
    """
    by_name = {t.name.lower(): t.id for t in tenants}
    by_id = {t.id for t in tenants}
    ids, misses = [], []
    for sel in (s.strip() for s in selectors):
        if not sel:
            continue
        if any(ch in sel for ch in "*?["):
            pat = sel.lower()
            hits = [t.id for t in tenants
                    if fnmatch.fnmatchcase(t.name.lower(), pat)]
            if hits:
                ids.extend(hits)
            else:
                misses.append(sel)
        elif sel in by_id:
            ids.append(sel)
        elif sel.lower() in by_name:
            ids.append(by_name[sel.lower()])
        else:
            misses.append(sel)
    if misses:
        sys.exit(f"no tenant matched: {', '.join(misses)}  "
                 f"(run with --list-tenants to see valid names)")
    seen, unique = set(), []
    for tid in ids:
        if tid not in seen:
            seen.add(tid)
            unique.append(tid)
    return unique


def print_tenant_tree(tenants):
    """Print tenants as a hierarchy; rollups marked with a descendant count."""
    by_id = {t.id: t for t in tenants}
    children = {}
    for t in tenants:
        children.setdefault(t.parent, []).append(t)

    def descendant_count(tid):
        return sum(1 + descendant_count(c.id) for c in children.get(tid, []))

    seen = set()

    def walk(t, depth):
        if t.id in seen:           # guard against an unexpected parent cycle
            return
        seen.add(t.id)
        label = "  " * depth + t.name
        if t.type == "multiClient":
            label += f"  [rollup · {descendant_count(t.id)} below]"
        print(f"  {label:<52} {t.id}")
        for child in sorted(children.get(t.id, []), key=lambda x: x.name):
            walk(child, depth + 1)

    # roots are tenants whose parent is not itself a visible tenant
    roots = sorted((t for t in tenants if t.parent not in by_id),
                   key=lambda x: x.name)
    for root in roots:
        walk(root, 0)
    rollups = sum(1 for t in tenants if t.type == "multiClient")
    print(f"total: {len(tenants)}  ({rollups} rollups, "
          f"{len(tenants) - rollups} clients)")


def split_csv(value):
    """Split a comma-separated CLI value into a clean list of selectors."""
    return [s.strip() for s in value.split(",") if s.strip()] if value else []


def matches_any(value, patterns):
    """True if `value` matches any glob/literal pattern, case-insensitively."""
    v = (value or "").lower()
    return any(fnmatch.fnmatchcase(v, p.lower()) for p in patterns)


def _passes(value, include, exclude):
    """True if value matches the include set (or it is empty) and no exclude."""
    if include and not matches_any(value, include):
        return False
    if exclude and matches_any(value, exclude):
        return False
    return True


def apply_attr_filters(devices, vendor_inc, vendor_exc, model_inc, model_exc):
    """Filter devices by vendorName / makeModel patterns (client-side).

    For each attribute, keep devices that match an include pattern (when any
    are given) and do not match any exclude pattern; exclude wins on conflict.
    """
    specs = (("vendor", "vendorName", vendor_inc, vendor_exc),
             ("model", "makeModel", model_inc, model_exc))
    for label, key, include, exclude in specs:
        if not include and not exclude:
            continue
        seen = {(d.get("attributes", {}).get(key) or "") for d in devices}
        for kind, pats in (("", include), ("exclude-", exclude)):
            for p in pats:
                if not any(matches_any(v, [p]) for v in seen):
                    print(f"warning: --{kind}{label} pattern {p!r} "
                          f"matched no device", file=sys.stderr)
        before = len(devices)
        devices = [d for d in devices
                   if _passes(d.get("attributes", {}).get(key),
                              include, exclude)]
        applied = []
        if include:
            applied.append(f"keep {'|'.join(include)}")
        if exclude:
            applied.append(f"drop {'|'.join(exclude)}")
        print(f"{label} filter ({'; '.join(applied)}): "
              f"kept {len(devices)} of {before}")
    return devices


def write_csv(devices, tenant_name, out_path):
    cols = [
        "tenant", "deviceName", "deviceType", "vendorName", "makeModel",
        "ipAddresses", "serialNumber", "firmwareVersion", "softwareVersion",
        "onlineStatus", "lastSeenTime", "deviceId",
    ]
    vendor_counts = {}
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for dev in devices:
            a = dev.get("attributes", {})
            rel = dev.get("relationships", {})
            tid = (rel.get("tenant", {}).get("data") or {}).get("id", "")
            ips = a.get("ipAddresses") or []
            vendor = a.get("vendorName", "") or "(unknown)"
            vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
            w.writerow({
                "tenant": tenant_name.get(tid, tid),
                "deviceName": a.get("deviceName", ""),
                "deviceType": a.get("deviceType", ""),
                "vendorName": a.get("vendorName", ""),
                "makeModel": a.get("makeModel", ""),
                "ipAddresses": ";".join(ips) if isinstance(ips, list) else ips,
                "serialNumber": a.get("serialNumber", ""),
                "firmwareVersion": a.get("firmwareVersion", ""),
                "softwareVersion": a.get("softwareVersion", ""),
                "onlineStatus": a.get("onlineStatus", ""),
                "lastSeenTime": a.get("lastSeenTime", ""),
                "deviceId": dev.get("id", ""),
            })
    return vendor_counts


def main():
    ap = argparse.ArgumentParser(description="Pull firewall inventory from Auvik.")
    ap.add_argument("--tenant",
                    help="comma-separated tenant names, IDs, or glob patterns "
                         "(e.g. 'southwell*'); quote patterns so the shell "
                         "does not expand them. Omit to pull every tenant.")
    ap.add_argument("--vendor",
                    help="comma-separated vendorName values or glob patterns "
                         "(e.g. 'Palo*'); keeps only matching devices")
    ap.add_argument("--exclude-vendor",
                    help="comma-separated vendorName values or glob patterns "
                         "to drop (inverse of --vendor)")
    ap.add_argument("--model",
                    help="comma-separated makeModel values or glob patterns "
                         "(e.g. 'PA-*'); keeps only matching devices")
    ap.add_argument("--exclude-model",
                    help="comma-separated makeModel values or glob patterns "
                         "to drop (inverse of --model)")
    ap.add_argument("--out", help="output CSV path (default: auvik_firewalls.csv, "
                                  "or auvik_firewalls_<tenant>.csv when filtered)")
    ap.add_argument("--list-tenants", action="store_true",
                    help="print the tenant hierarchy (rollups + clients) and exit")
    args = ap.parse_args()

    tenants = fetch_tenants()
    tenant_name = {t.id: t.name for t in tenants}

    if args.list_tenants:
        print_tenant_tree(tenants)
        return

    query = {"filter[deviceType]": "firewall", "page[first]": "100"}
    selectors = split_csv(args.tenant)
    if selectors:
        ids = resolve_tenants(selectors, tenants)
        query["tenants"] = ",".join(ids)
        print(f"filtering to {len(ids)} tenant(s): "
              f"{', '.join(tenant_name[i] for i in ids)}")
    else:
        print("no --tenant given: pulling all tenants")

    vendor_inc = split_csv(args.vendor)
    vendor_exc = split_csv(args.exclude_vendor)
    model_inc = split_csv(args.model)
    model_exc = split_csv(args.exclude_model)

    # default output name reflects every active filter, so a filtered pull
    # never clobbers the full-inventory auvik_firewalls.csv; exclude patterns
    # are prefixed 'not' (e.g. --exclude-vendor 'Palo*' -> ..._notpalo.csv)
    if args.out:
        out_path = args.out
    else:
        bits = [re.sub(r"[^a-z0-9]+", "", s.lower())
                for s in selectors + vendor_inc + model_inc]
        bits += ["not" + re.sub(r"[^a-z0-9]+", "", s.lower())
                 for s in vendor_exc + model_exc]
        slug = "-".join(b for b in bits if b)[:60]
        name = f"auvik_firewalls_{slug}.csv" if slug else "auvik_firewalls.csv"
        out_path = os.path.join(HERE, name)

    url = f"{BASE}/inventory/device/info?" + urllib.parse.urlencode(query)
    devices = get_all(url)
    print(f"firewall devices: {len(devices)}")
    devices = apply_attr_filters(devices, vendor_inc, vendor_exc,
                                 model_inc, model_exc)
    if not devices:
        print("no devices matched the filters — no CSV written")
        return

    vendor_counts = write_csv(devices, tenant_name, out_path)
    print(f"wrote {out_path}")
    print("by vendor:")
    for v, n in sorted(vendor_counts.items(), key=lambda x: -x[1]):
        print(f"  {n:4d}  {v}")


if __name__ == "__main__":
    main()
