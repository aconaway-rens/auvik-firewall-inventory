"""Enrich Auvik firewall inventory with EoL dates and critical CVE counts.

Software EoL is fetched from endoflife.date (cached 7 days).
Critical CVEs are fetched from the NVD API by virtual CPE match (cached 1 day).
Hardware EoL is read from data/hardware_eol.json (hand-curated).

All lookups are best-effort: any failure returns (None, None) and prints a
single warning to stderr so the inventory pull is never blocked.
"""
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(HERE, ".cache")
DATA_DIR = os.path.join(HERE, "data")
_SSL = ssl.create_default_context()

EOL_TTL_SECS = 7 * 86400
CVE_TTL_SECS = 1 * 86400
WORKAROUND_TTL_SECS = 30 * 86400

# NVD throttles to 5 req / 30s unguarded, 50 req / 30s with an API key.
# Pad by ~10% to stay clear of the rolling window.
_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_INTERVAL_NOKEY = 6.5
_NVD_INTERVAL_KEY = 0.65
_NVD_LAST_CALL = 0.0

# Map of NVD CPE (vendor, product) for each endoflife.date product slug
_CPE = {
    "panos":   ("paloaltonetworks", "pan-os"),
    "fortios": ("fortinet", "fortios"),
    "junos":   ("juniper", "junos"),
    "sonicos": ("sonicwall", "sonicos"),
}


def _vendor_product(vendor):
    """Map an Auvik vendorName to an endoflife.date product slug, or None."""
    v = (vendor or "").lower()
    if "palo alto" in v:
        return "panos"
    if "fortinet" in v:
        return "fortios"
    if "juniper" in v:
        return "junos"
    if "sonicwall" in v:
        return "sonicos"
    return None


def _normalize_version(version):
    """Strip vendor suffixes and keep the first numeric major[.minor[.patch]] run.

    Auvik returns things like '11.1.10-h10' or '7.4.5,build...,...'; both reduce
    to the canonical numeric tuple endoflife.date and NVD agree on.
    """
    if not version:
        return None
    m = re.match(r"\s*(\d+(?:\.\d+){1,3})", version)
    return m.group(1) if m else None


def _cycle(version):
    """Return the major.minor cycle key used by endoflife.date (e.g. '11.1')."""
    if not version:
        return None
    parts = version.split(".")
    if len(parts) < 2:
        return None
    return f"{parts[0]}.{parts[1]}"


def _days_until(date_str):
    try:
        d = datetime.strptime(date_str, "%Y-%m-%d").date()
        return (d - date.today()).days
    except (ValueError, TypeError):
        return None


def _cache_path(kind, key):
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", key)
    d = os.path.join(CACHE_DIR, kind)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, f"{safe}.json")


def _cached_fetch(kind, key, ttl_secs, fetcher, refresh=False):
    """Return cached JSON or call fetcher(); on fetch error, fall back to stale.

    A failed fetch with a stale cache present returns the stale data — better to
    show last-known dates than blank cells when the network blips mid-run.
    """
    path = _cache_path(kind, key)
    if not refresh and os.path.exists(path):
        if time.time() - os.path.getmtime(path) < ttl_secs:
            try:
                with open(path) as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                pass
    try:
        data = fetcher()
    except (urllib.error.URLError, urllib.error.HTTPError,
            TimeoutError, json.JSONDecodeError) as e:
        sys.stderr.write(f"warn: {kind} fetch failed for {key!r}: {e}\n")
        if os.path.exists(path):
            try:
                with open(path) as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                return None
        return None
    with open(path, "w") as f:
        json.dump(data, f)
    return data


def _http_get_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, context=_SSL, timeout=timeout) as r:
        return json.load(r)


_HW_EOL = None


def _load_hardware_eol():
    global _HW_EOL
    if _HW_EOL is None:
        path = os.path.join(DATA_DIR, "hardware_eol.json")
        try:
            with open(path) as f:
                _HW_EOL = json.load(f)
        except (OSError, json.JSONDecodeError):
            _HW_EOL = {}
    return _HW_EOL


def hardware_eol(vendor, model):
    """Return (eol_iso, days_until_eol). (None, None) when model is unknown."""
    table = _load_hardware_eol()
    rec = (table.get(vendor) or {}).get(model)
    if not rec:
        return None, None
    eol = rec.get("end_of_life")
    if not eol:
        return None, None
    return eol, _days_until(eol)


def software_eol(vendor, software_version, refresh=False):
    """Return (eol_iso, days_until_eol) for the running PAN-OS/FortiOS/etc.

    Looks up the major.minor cycle on endoflife.date. Returns ('EOL', -1) when
    the cycle is flagged EOL but no specific date is published.
    """
    product = _vendor_product(vendor)
    if not product:
        return None, None
    version = _normalize_version(software_version)
    cycle = _cycle(version)
    if not cycle:
        return None, None

    def fetch():
        return _http_get_json(f"https://endoflife.date/api/{product}.json")

    data = _cached_fetch("eol", product, EOL_TTL_SECS, fetch, refresh=refresh)
    if not data:
        return None, None
    for entry in data:
        if entry.get("cycle") == cycle:
            eol = entry.get("eol")
            if isinstance(eol, str):
                return eol, _days_until(eol)
            if eol is True:
                return "EOL", -1
            return None, None
    return None, None


def _nvd_throttle(api_key):
    global _NVD_LAST_CALL
    interval = _NVD_INTERVAL_KEY if api_key else _NVD_INTERVAL_NOKEY
    elapsed = time.time() - _NVD_LAST_CALL
    if elapsed < interval:
        time.sleep(interval - elapsed)
    _NVD_LAST_CALL = time.time()


NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"


def critical_cves(vendor, software_version, api_key=None, refresh=False):
    """Return a list of CVSS-Critical CVE detail dicts, or None on failure.

    Uses NVD's virtualMatchString so a vulnerability declared against a range
    (e.g. 'all 11.1 < 11.1.12') matches the specific running version. Each
    returned dict has: id, score, severity, description, references (list of
    {url, source, tags}). Empty list means no critical CVEs found.
    """
    product = _vendor_product(vendor)
    if not product or product not in _CPE:
        return None
    version = _normalize_version(software_version)
    if not version:
        return None
    cpe_vendor, cpe_product = _CPE[product]
    cpe = f"cpe:2.3:o:{cpe_vendor}:{cpe_product}:{version}"
    cache_key = f"{cpe_vendor}__{cpe_product}__{version}"

    def fetch():
        _nvd_throttle(api_key)
        params = {"virtualMatchString": cpe, "cvssV3Severity": "CRITICAL"}
        url = f"{_NVD_BASE}?" + urllib.parse.urlencode(params)
        headers = {"apiKey": api_key} if api_key else {}
        return _http_get_json(url, headers=headers, timeout=30)

    data = _cached_fetch("cve", cache_key, CVE_TTL_SECS, fetch, refresh=refresh)
    if not data:
        return None
    out, seen = [], set()
    for v in (data.get("vulnerabilities") or []):
        cve = v.get("cve") or {}
        cid = cve.get("id")
        if not cid or cid in seen:
            continue
        seen.add(cid)
        out.append({
            "id": cid,
            "score": _first_cvss_score(cve),
            "severity": _first_cvss_severity(cve),
            "description": _english_description(cve),
            "references": _references(cve),
        })
    return sorted(out, key=lambda x: x["id"])


def _first_cvss_score(cve):
    for m in (cve.get("metrics", {}).get("cvssMetricV31") or []):
        return (m.get("cvssData") or {}).get("baseScore")
    return None


def _first_cvss_severity(cve):
    for m in (cve.get("metrics", {}).get("cvssMetricV31") or []):
        return (m.get("cvssData") or {}).get("baseSeverity")
    return None


def _english_description(cve):
    for d in (cve.get("descriptions") or []):
        if d.get("lang") == "en":
            return d.get("value") or ""
    return ""


def _references(cve):
    out = []
    for r in (cve.get("references") or []):
        url = r.get("url")
        if not url:
            continue
        out.append({
            "url": url,
            "source": r.get("source") or "",
            "tags": list(r.get("tags") or []),
        })
    return out


# ---------- Workaround / mitigation prose (vendor PSIRT scrape) ----------

def workarounds_for(cve_id, references, refresh=False):
    """Return {text, source_url} for vendor-published workarounds, or None.

    Only Palo Alto is implemented today: when a security.paloaltonetworks.com
    URL referencing this CVE is in the NVD references, fetch the PSIRT page
    and extract the "Workarounds and Mitigations" section. Cached 30 days.
    Returning None is silent — the CVE card just omits the section.
    """
    pa_url = None
    for r in (references or []):
        url = r.get("url") if isinstance(r, dict) else None
        if url and "security.paloaltonetworks.com" in url and cve_id in url:
            pa_url = url
            break
    if not pa_url:
        return None

    def fetch():
        return _fetch_palo_workarounds(pa_url)

    return _cached_fetch("workarounds", cve_id, WORKAROUND_TTL_SECS,
                         fetch, refresh=refresh)


def _fetch_palo_workarounds(url):
    """Fetch a Palo PSIRT page and pull the workaround prose, or None."""
    req = urllib.request.Request(url, headers={
        "User-Agent": "auvik-firewall-inventory/1.0 (+stdlib urllib)",
    })
    with urllib.request.urlopen(req, context=_SSL, timeout=30) as r:
        raw = r.read().decode("utf-8", errors="replace")
    for title in ("Workarounds and Mitigations", "Workarounds", "Solution"):
        text = _extract_html_section(raw, title)
        if text:
            return {"text": text, "source_url": url}
    return None


def _extract_html_section(html_text, title):
    """Return the prose under an <h2>/<h3>/<h4> with the given title, or None.

    Naive regex extraction — works because the PSIRT pages are static HTML
    with predictable heading structure. Falls back to None on any miss so
    callers can try alternative titles.
    """
    pattern = (rf'<h[2-4][^>]*>\s*{re.escape(title)}\s*</h[2-4]>'
               r'(.*?)(?=<h[2-4][^>]*>|</main|</body)')
    m = re.search(pattern, html_text, re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    return _html_fragment_to_text(m.group(1))


def _html_fragment_to_text(fragment):
    """Strip tags, preserve paragraph + bullet structure."""
    # Block-level boundaries become newlines.
    s = re.sub(r'<\s*(p|div|br|h\d|ul|ol|tr|table)[^>]*>',
               '\n', fragment, flags=re.IGNORECASE)
    s = re.sub(r'</\s*(p|div|h\d|ul|ol|tr|table)\s*>',
               '\n', s, flags=re.IGNORECASE)
    # Bullets.
    s = re.sub(r'<\s*li[^>]*>', '\n• ', s, flags=re.IGNORECASE)
    s = re.sub(r'</\s*li\s*>', '', s, flags=re.IGNORECASE)
    # Anything else just drops its tags.
    s = re.sub(r'<[^>]+>', '', s)
    s = html.unescape(s)
    # Normalize whitespace: collapse runs, keep paragraph breaks.
    s = re.sub(r'[ \t]+', ' ', s)
    s = re.sub(r'\n[ \t]+', '\n', s)
    s = re.sub(r'\n{3,}', '\n\n', s)
    return s.strip() or None
