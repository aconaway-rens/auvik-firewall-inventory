#!/usr/bin/env python3
"""Pull firewall inventory from the Auvik API and write a self-contained HTML
review report — inventory + EoL flags + critical CVE detail with mitigation
links.

Reads credentials from .env (AUVIK_USER, AUVIK_KEY, AUVIK_CLUSTER, optional
NVD_API_KEY) in this directory. Optionally filters the pull to one or more
Auvik tenants.

Usage:
  python3 pull_auvik_firewalls.py                        # all tenants
  python3 pull_auvik_firewalls.py --tenant redeyeinternal
  python3 pull_auvik_firewalls.py --tenant redeye,frontier --out fw.html
  python3 pull_auvik_firewalls.py --tenant 'southwell*'  # glob (quote it!)
  python3 pull_auvik_firewalls.py --vendor 'Palo*'       # filter by vendor
  python3 pull_auvik_firewalls.py --vendor Fortinet --model 'FortiGate*'
  python3 pull_auvik_firewalls.py --exclude-vendor 'Palo*'  # drop a vendor
  python3 pull_auvik_firewalls.py --list-tenants         # show tenant tree
"""
import argparse
import base64
import fnmatch
import html as _html
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import namedtuple
from datetime import datetime

import enrich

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


def warm_enrichment_cache(devices, *, do_eol, do_cve, nvd_key, refresh):
    """Pre-fetch EoL/CVE data once per unique (vendor, softwareVersion) pair.

    Per-device lookups during CSV write then hit the disk cache instantly; this
    is also where the user sees progress for slow NVD calls (~6s without a key).
    """
    if not (do_eol or do_cve):
        return
    seen = set()
    for d in devices:
        a = d.get("attributes", {})
        vendor, ver = a.get("vendorName", ""), a.get("softwareVersion", "")
        if vendor and ver:
            seen.add((vendor, ver))
    if not seen:
        return
    print(f"enriching: {len(seen)} unique software version(s)")
    for i, (vendor, ver) in enumerate(sorted(seen), 1):
        print(f"  [{i}/{len(seen)}] {vendor} {ver}", flush=True)
        if do_eol:
            enrich.software_eol(vendor, ver, refresh=refresh)
        if do_cve:
            enrich.critical_cves(vendor, ver, api_key=nvd_key, refresh=refresh)


def _eol_class(days):
    """Map a days-until-EoL value to a traffic-light CSS class."""
    if days is None:
        return ""
    if days <= 90:
        return "crit"
    if days <= 365:
        return "warn"
    return "ok"


def _eol_cell(date_str, days):
    """Render an EoL date cell: '2027-05-03 (327d)' with severity colour."""
    if not date_str:
        return '<td class="muted">—</td>'
    cls = _eol_class(days)
    label = _html.escape(date_str)
    if days is not None:
        label += f" <span class=\"days\">({days}d)</span>"
    return f'<td class="{cls}">{label}</td>'


def _tag_class(tag):
    t = tag.lower()
    if "mitigation" in t:
        return "tag mitigation"
    if "patch" in t:
        return "tag patch"
    if "vendor" in t:
        return "tag vendor"
    return "tag"


_CSS = """
:root {
  --ok: #1a7f37; --warn: #b45309; --crit: #b91c1c;
  --fg: #1f2937; --muted: #6b7280; --border: #e5e7eb; --soft: #f9fafb;
}
* { box-sizing: border-box; }
body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI",
       system-ui, sans-serif; color: var(--fg); margin: 0;
       padding: 2rem 1.5rem; max-width: 1280px; margin-inline: auto; }
h1 { margin: 0 0 0.25rem 0; }
h2 { border-bottom: 1px solid var(--border); padding-bottom: 0.3rem;
     margin-top: 2.5rem; }
h3 { margin: 0 0 0.3rem 0; }
.meta { color: var(--muted); margin: 0 0 1.5rem 0; }
.summary { display: flex; gap: 1rem; flex-wrap: wrap; }
.card { background: var(--soft); border: 1px solid var(--border);
        border-radius: 8px; padding: 0.8rem 1.2rem; min-width: 180px; }
.card .num { font-size: 1.6rem; font-weight: 600; line-height: 1.1; }
.card .label { font-size: 12px; color: var(--muted); text-transform: uppercase;
               letter-spacing: 0.04em; }
.card.crit .num { color: var(--crit); }
.card.warn .num { color: var(--warn); }
.card.ok   .num { color: var(--ok); }
table { border-collapse: collapse; width: 100%; font-size: 13px;
        margin-top: 0.5rem; }
th, td { text-align: left; padding: 0.5rem 0.6rem;
         border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: #f3f4f6; position: sticky; top: 0; }
th.chk, td.chk { text-align: center; white-space: nowrap; width: 1%; }
td.chk input { width: 1.1rem; height: 1.1rem; cursor: pointer; }
tbody tr:hover { background: var(--soft); }
.ok   { color: var(--ok); }
.warn { color: var(--warn); }
.crit { color: var(--crit); font-weight: 600; }
.muted, .days { color: var(--muted); font-weight: normal; }
.cve-list a { display: inline-block; margin-right: 0.4rem; }
.cve-card { border: 1px solid var(--border); border-left: 4px solid var(--crit);
            border-radius: 6px; padding: 1rem 1.2rem; margin: 1rem 0; }
.cve-card .meta { margin: 0.1rem 0 0.6rem 0; font-size: 12px; }
.cve-card .desc { white-space: pre-wrap; margin: 0.5rem 0 0.8rem 0; }
.cve-card h4 { margin: 0.8rem 0 0.3rem 0; font-size: 13px;
               text-transform: uppercase; letter-spacing: 0.04em;
               color: var(--muted); }
.tag { display: inline-block; padding: 1px 6px; margin: 0 4px 2px 0;
       border-radius: 3px; background: #f3f4f6; font-size: 11px;
       color: var(--muted); }
.tag.mitigation { background: #fef3c7; color: #92400e; }
.tag.vendor     { background: #dbeafe; color: #1e40af; }
.tag.patch      { background: #dcfce7; color: #166534; }
ul.refs { padding-left: 0; list-style: none; }
ul.refs li { margin: 0.25rem 0; word-break: break-all; }
.affected { font-size: 12px; color: var(--muted); margin: 0.3rem 0 0; }
.workaround { background: #fffbeb; border: 1px solid #fcd34d;
              border-radius: 4px; padding: 0.7rem 1rem; margin: 0.7rem 0; }
.workaround h4 { color: #92400e; margin: 0 0 0.4rem 0; }
.workaround .body { white-space: pre-wrap; }
.workaround .source { color: var(--muted); font-size: 11px;
                      margin-top: 0.6rem; word-break: break-all; }
"""


def _render_cve_card(cve, affected_devices, workaround=None):
    score = cve.get("score")
    sev = cve.get("severity") or ""
    score_str = f"CVSS {score:g} {sev}" if score is not None else sev
    refs_html = ""
    for r in cve.get("references", []):
        url = _html.escape(r["url"])
        tags_html = "".join(
            f'<span class="{_tag_class(t)}">{_html.escape(t)}</span>'
            for t in r.get("tags", [])
        )
        src = _html.escape(r.get("source") or "")
        refs_html += (f'<li>{tags_html}<a href="{url}" target="_blank" '
                      f'rel="noopener">{url}</a>'
                      f'{" <span class=\"muted\">— " + src + "</span>" if src else ""}'
                      '</li>')
    if not refs_html:
        refs_html = '<li class="muted">No references published.</li>'
    affected_html = ""
    if affected_devices:
        names = ", ".join(_html.escape(f"{t}/{n}") for t, n in affected_devices)
        affected_html = f'<p class="affected">Affected: {names}</p>'
    desc = _html.escape(cve.get("description") or "")
    if not desc:
        desc = '<span class="muted">No description published.</span>'

    workaround_html = ""
    if workaround:
        body = _html.escape(workaround.get("text") or "")
        src = _html.escape(workaround.get("source_url") or "")
        workaround_html = (
            '<div class="workaround">'
            '<h4>Workarounds &amp; mitigations</h4>'
            f'<div class="body">{body}</div>'
            f'<div class="source">from <a href="{src}" target="_blank" '
            f'rel="noopener">{src}</a></div>'
            '</div>'
        )

    return (
        f'<article class="cve-card" id="{_html.escape(cve["id"])}">'
        f'<h3><a href="{enrich.NVD_DETAIL_URL}{_html.escape(cve["id"])}" '
        f'target="_blank" rel="noopener">{_html.escape(cve["id"])}</a></h3>'
        f'<p class="meta crit">{_html.escape(score_str)}</p>'
        f'<p class="desc">{desc}</p>'
        f'{affected_html}'
        f'{workaround_html}'
        f'<h4>References</h4>'
        f'<ul class="refs">{refs_html}</ul>'
        f'</article>'
    )


def _render_device_row(row):
    # stable per-device key for checkbox persistence: prefer serial, fall back
    # to tenant/device when the serial is blank so the key survives regenerations
    rkey = _html.escape(row["serial"] or f'{row["tenant"]}/{row["deviceName"]}',
                        quote=True)
    cves_html = '<span class="muted">—</span>'
    if row["cves"]:
        cves_html = '<span class="cve-list">' + "".join(
            f'<a href="#{_html.escape(c["id"])}" class="crit">'
            f'{_html.escape(c["id"])}</a>'
            for c in row["cves"]
        ) + '</span>'
    elif row["cves_unavailable"]:
        cves_html = '<span class="muted">n/a</span>'
    return (
        "<tr>"
        f'<td>{_html.escape(row["tenant"])}</td>'
        f'<td>{_html.escape(row["deviceName"])}</td>'
        f'<td>{_html.escape(row["vendor"])}</td>'
        f'<td>{_html.escape(row["model"])}</td>'
        f'<td>{_html.escape(row["serial"])}</td>'
        f'<td>{_html.escape(row["softwareVersion"])}</td>'
        f'{_eol_cell(row["hw_date"], row["hw_days"])}'
        f'{_eol_cell(row["sw_date"], row["sw_days"])}'
        f'<td>{cves_html}</td>'
        f'<td class="chk"><input type="checkbox" data-key="{rkey}|gen"></td>'
        f'<td class="chk"><input type="checkbox" data-key="{rkey}|coll"></td>'
        f'<td class="chk"><input type="checkbox" data-key="{rkey}|analyzed"></td>'
        "</tr>"
    )


def write_html(devices, tenant_name, out_path, *, do_eol=True, do_cve=True,
               do_workarounds=True, nvd_key=None, refresh_cache=False,
               filter_summary=""):
    """Render the inventory + EoL + CVE report as a single self-contained HTML file."""
    rows = []
    unique_cves = {}        # id -> detail dict
    cve_devices = {}        # id -> [(tenant, deviceName), ...]
    vendor_counts = {}

    for dev in devices:
        a = dev.get("attributes", {})
        rel = dev.get("relationships", {})
        tid = (rel.get("tenant", {}).get("data") or {}).get("id", "")
        vendor = a.get("vendorName", "") or "(unknown)"
        vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
        model = a.get("makeModel") or ""
        sw_ver = a.get("softwareVersion") or ""

        hw_date = hw_days = sw_date = sw_days = None
        cves = []
        cves_unavailable = False
        if do_eol:
            hw_date, hw_days = enrich.hardware_eol(vendor, model)
            sw_date, sw_days = enrich.software_eol(vendor, sw_ver,
                                                   refresh=refresh_cache)
        if do_cve:
            result = enrich.critical_cves(vendor, sw_ver, api_key=nvd_key,
                                          refresh=refresh_cache)
            if result is None:
                cves_unavailable = True
            else:
                cves = result

        tenant_label = tenant_name.get(tid, tid)
        row = {
            "tenant": tenant_label,
            "deviceName": a.get("deviceName") or "",
            "vendor": vendor,
            "model": model,
            "serial": a.get("serialNumber") or "",
            "softwareVersion": sw_ver,
            "hw_date": hw_date, "hw_days": hw_days,
            "sw_date": sw_date, "sw_days": sw_days,
            "cves": cves,
            "cves_unavailable": cves_unavailable,
        }
        rows.append(row)
        for c in cves:
            unique_cves.setdefault(c["id"], c)
            cve_devices.setdefault(c["id"], []).append(
                (tenant_label, row["deviceName"]))

    rows.sort(key=lambda r: (r["tenant"], r["deviceName"]))

    workarounds_map = {}
    if do_workarounds and unique_cves:
        print(f"fetching workarounds for {len(unique_cves)} CVE(s)")
        for i, cid in enumerate(sorted(unique_cves), 1):
            print(f"  [{i}/{len(unique_cves)}] {cid}", flush=True)
            wa = enrich.workarounds_for(cid,
                                        unique_cves[cid].get("references"),
                                        refresh=refresh_cache)
            if wa:
                workarounds_map[cid] = wa

    hw_soon = sum(1 for r in rows
                  if r["hw_days"] is not None and r["hw_days"] <= 365)
    sw_soon = sum(1 for r in rows
                  if r["sw_days"] is not None and r["sw_days"] <= 365)
    cve_devs = sum(1 for r in rows if r["cves"])

    title = "Auvik Firewall Review"
    if filter_summary:
        title += f" — {filter_summary}"
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    cards_html = "".join(
        _render_cve_card(unique_cves[cid], cve_devices.get(cid, []),
                         workaround=workarounds_map.get(cid))
        for cid in sorted(unique_cves)
    ) or '<p class="muted">No critical CVEs found for the running software versions.</p>'

    rows_html = "".join(_render_device_row(r) for r in rows)

    out = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{_html.escape(title)}</title>
<style>{_CSS}</style>
</head>
<body>
<h1>{_html.escape(title)}</h1>
<p class="meta">Generated {generated} · {len(rows)} firewall(s)
{(" · filter: " + _html.escape(filter_summary)) if filter_summary else ""}</p>

<section>
<div class="summary">
  <div class="card {'warn' if hw_soon else 'ok'}">
    <div class="num">{hw_soon}</div>
    <div class="label">Hardware EoL ≤ 365 days</div>
  </div>
  <div class="card {'warn' if sw_soon else 'ok'}">
    <div class="num">{sw_soon}</div>
    <div class="label">Software EoL ≤ 365 days</div>
  </div>
  <div class="card {'crit' if cve_devs else 'ok'}">
    <div class="num">{cve_devs}</div>
    <div class="label">Devices with critical CVEs</div>
  </div>
  <div class="card">
    <div class="num">{len(unique_cves)}</div>
    <div class="label">Unique critical CVEs</div>
  </div>
</div>
</section>

<h2>Inventory</h2>
<table>
<thead>
<tr>
  <th>Tenant</th><th>Device</th><th>Vendor</th><th>Model</th>
  <th>Serial</th><th>Software</th><th>HW EoL</th><th>SW EoL</th>
  <th>Critical CVEs</th>
  <th class="chk">TSF Gen</th><th class="chk">TSF Coll</th><th class="chk">TSF Analyzed</th>
</tr>
</thead>
<tbody>
{rows_html}
</tbody>
</table>

<h2>Critical CVEs</h2>
{cards_html}

<script>
// Persist the TSF checkboxes in localStorage, keyed by device + column, so
// ticks survive page reloads and report regenerations. Storage key is scoped
// per report file so different tenants' reports don't collide.
(function () {{
  var NS = "tsf:" + location.pathname + ":";
  document.querySelectorAll('input[type=checkbox][data-key]').forEach(function (box) {{
    var k = NS + box.dataset.key;
    if (localStorage.getItem(k) === "1") box.checked = true;
    box.addEventListener("change", function () {{
      if (box.checked) localStorage.setItem(k, "1");
      else localStorage.removeItem(k);
    }});
  }});
}})();
</script>

</body>
</html>
"""
    with open(out_path, "w") as f:
        f.write(out)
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
    ap.add_argument("--out", help="full output HTML path (default: auvik_firewalls.html, "
                                  "or auvik_firewalls_<filter>.html when filtered)")
    ap.add_argument("--out-dir",
                    help="directory to drop the auto-named HTML report into; "
                         "created if missing. Mutually exclusive with --out.")
    ap.add_argument("--list-tenants", action="store_true",
                    help="print the tenant hierarchy (rollups + clients) and exit")
    ap.add_argument("--no-enrich", action="store_true",
                    help="skip EoL + CVE enrichment (fastest; offline-safe)")
    ap.add_argument("--no-eol", action="store_true",
                    help="skip hardware/software EoL lookup")
    ap.add_argument("--no-cve", action="store_true",
                    help="skip NVD critical-CVE lookup")
    ap.add_argument("--no-workarounds", action="store_true",
                    help="skip vendor PSIRT page fetch for workaround prose")
    ap.add_argument("--refresh-cache", action="store_true",
                    help="ignore cache TTLs and refetch endoflife.date / NVD")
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
    # never clobbers the full-inventory auvik_firewalls.html; exclude patterns
    # are prefixed 'not' (e.g. --exclude-vendor 'Palo*' -> ..._notpalo.html)
    if args.out and args.out_dir:
        sys.exit("--out (full path) and --out-dir (folder) are mutually exclusive")
    bits = [re.sub(r"[^a-z0-9]+", "", s.lower())
            for s in selectors + vendor_inc + model_inc]
    bits += ["not" + re.sub(r"[^a-z0-9]+", "", s.lower())
             for s in vendor_exc + model_exc]
    slug = "-".join(b for b in bits if b)[:60]
    if args.out:
        out_path = args.out
    else:
        out_dir = args.out_dir or HERE
        os.makedirs(out_dir, exist_ok=True)
        name = f"auvik_firewalls_{slug}.html" if slug else "auvik_firewalls.html"
        out_path = os.path.join(out_dir, name)

    url = f"{BASE}/inventory/device/info?" + urllib.parse.urlencode(query)
    devices = get_all(url)
    print(f"firewall devices: {len(devices)}")
    devices = apply_attr_filters(devices, vendor_inc, vendor_exc,
                                 model_inc, model_exc)
    if not devices:
        print("no devices matched the filters — no report written")
        return

    do_eol = not (args.no_enrich or args.no_eol)
    do_cve = not (args.no_enrich or args.no_cve)
    do_workarounds = do_cve and not args.no_workarounds
    nvd_key = env.get("NVD_API_KEY") or None
    if do_cve and not nvd_key:
        print("note: no NVD_API_KEY in .env — NVD calls throttled to ~6s each",
              file=sys.stderr)

    warm_enrichment_cache(devices, do_eol=do_eol, do_cve=do_cve,
                          nvd_key=nvd_key, refresh=args.refresh_cache)

    vendor_counts = write_html(devices, tenant_name, out_path,
                               do_eol=do_eol, do_cve=do_cve,
                               do_workarounds=do_workarounds,
                               nvd_key=nvd_key,
                               refresh_cache=args.refresh_cache,
                               filter_summary=slug)
    print(f"wrote {out_path}")
    print("by vendor:")
    for v, n in sorted(vendor_counts.items(), key=lambda x: -x[1]):
        print(f"  {n:4d}  {v}")


if __name__ == "__main__":
    main()
