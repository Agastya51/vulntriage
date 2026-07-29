"""
Enrichment agent
----------------
A scanner tells you "this is High severity". That alone is a poor guide to what
to fix first, because it says nothing about whether anyone is actually
exploiting the thing. So for every CVE we ask three free public sources:

  NVD       (nvd.nist.gov)   -> official CVSS base score + description
  EPSS      (first.org)      -> probability of exploitation in the next 30 days
  CISA KEV  (cisa.gov)       -> is it on the "known exploited" list right now?

All three are free, public, and need no API key for what we're doing. NVD does
rate-limit anonymous callers to roughly 5 requests per 30 seconds, so we sleep
between calls and cache everything to disk.
"""

import json
import time
from pathlib import Path

import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

CACHE_DIR = Path(__file__).resolve().parent.parent / "cache"
CACHE_DIR.mkdir(exist_ok=True)

NVD_CACHE = CACHE_DIR / "nvd.json"
EPSS_CACHE = CACHE_DIR / "epss.json"
KEV_CACHE = CACHE_DIR / "kev.json"

# Anonymous NVD access is ~5 requests / 30s. 6.5s between calls keeps us clear.
NVD_DELAY_SECONDS = 6.5
REQUEST_TIMEOUT = 20


# ---------------------------------------------------------------- cache utils

SEED_DIR = Path(__file__).resolve().parent.parent / "data" / "seed_cache"


def _load_cache(path: Path) -> dict:
    """
    Read a cache file, falling back to the committed seed if there isn't one yet.

    The seed matters for a deployed demo. A hosted instance starts with an empty
    cache, so the first visitor would sit through a two-minute NVD crawl before
    seeing anything. Shipping answers for the sample scan's CVEs makes that first
    run instant. Seeds are only ever a starting point -- anything not in them is
    still fetched live.
    """
    if path.exists():
        try:
            return json.loads(path.read_text())
        except json.JSONDecodeError:
            pass

    seed = SEED_DIR / path.name
    if seed.exists():
        try:
            return json.loads(seed.read_text())
        except json.JSONDecodeError:
            pass

    return {}


def _save_cache(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2))


# ------------------------------------------------------------------ CISA KEV

def fetch_kev_catalog(force_refresh: bool = False) -> dict:
    """
    Download CISA's Known Exploited Vulnerabilities catalog once and keep it.
    Returns {cve_id: date_added}. This is a single request for the whole
    catalog, not one request per CVE.
    """
    cached = _load_cache(KEV_CACHE)
    if cached and not force_refresh:
        return cached

    try:
        resp = requests.get(KEV_FEED, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        payload = resp.json()

        catalog = {
            item["cveID"].upper(): item.get("dateAdded", "")
            for item in payload.get("vulnerabilities", [])
        }
        _save_cache(KEV_CACHE, catalog)
        return catalog

    except Exception as exc:
        print(f"  [KEV] could not fetch catalog: {exc}")
        return cached  # fall back to whatever we had, possibly empty


# ---------------------------------------------------------------------- EPSS

def fetch_epss_scores(cve_ids: list, force_refresh: bool = False) -> dict:
    """
    EPSS lets you ask for many CVEs at once, so we batch them.
    Returns {cve_id: {"probability": float, "percentile": float}}.
    """
    cache = _load_cache(EPSS_CACHE)
    wanted = [c for c in cve_ids if force_refresh or c not in cache]

    # 100 per request is comfortably within what the API accepts
    for i in range(0, len(wanted), 100):
        batch = wanted[i:i + 100]
        try:
            resp = requests.get(
                EPSS_API,
                params={"cve": ",".join(batch)},
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            for row in resp.json().get("data", []):
                cache[row["cve"].upper()] = {
                    "probability": float(row.get("epss", 0)),
                    "percentile": float(row.get("percentile", 0)),
                }
        except Exception as exc:
            print(f"  [EPSS] batch failed: {exc}")

        time.sleep(1)  # be polite

    _save_cache(EPSS_CACHE, cache)
    return cache


# ----------------------------------------------------------------------- NVD

def fetch_nvd_details(cve_id: str, cache: dict, force_refresh: bool = False) -> dict:
    """
    One CVE at a time -- NVD's API doesn't take a bulk CVE list.
    Returns {"cvss": float|None, "vector": str, "description": str}.
    """
    if cve_id in cache and not force_refresh:
        return cache[cve_id]

    result = {"cvss": None, "vector": "", "description": ""}

    try:
        resp = requests.get(
            NVD_API,
            params={"cveId": cve_id},
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "VulnTriage/1.0 (student project)"},
        )
        resp.raise_for_status()
        items = resp.json().get("vulnerabilities", [])

        if items:
            cve = items[0]["cve"]

            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    result["description"] = d.get("value", "")
                    break

            # Prefer CVSS v3.1, fall back to v3.0, then v2
            metrics = cve.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    data = metrics[key][0]["cvssData"]
                    result["cvss"] = float(data.get("baseScore", 0))
                    result["vector"] = data.get("vectorString", "")
                    break

    except Exception as exc:
        print(f"  [NVD] {cve_id}: {exc}")

    cache[cve_id] = result
    return result


# ------------------------------------------------------------ main entrypoint

def enrich(findings: list, progress_callback=None, force_refresh: bool = False) -> list:
    """
    Fill in cvss_score / epss_probability / in_kev on every finding that has a
    CVE. Findings without a CVE pass through untouched -- the scoring agent
    handles those using the scanner's own severity.
    """
    cve_ids = sorted({f.cve_id for f in findings if f.cve_id})

    if progress_callback:
        progress_callback(0.0, f"Found {len(cve_ids)} unique CVEs to enrich")

    # --- two bulk calls first, they're cheap ---
    kev_catalog = fetch_kev_catalog(force_refresh)
    if progress_callback:
        progress_callback(0.1, f"CISA KEV catalog loaded ({len(kev_catalog)} entries)")

    epss_scores = fetch_epss_scores(cve_ids, force_refresh)
    if progress_callback:
        progress_callback(0.2, f"EPSS scores loaded ({len(epss_scores)} entries)")

    # --- then NVD, one at a time, rate-limited ---
    nvd_cache = _load_cache(NVD_CACHE)
    uncached = [c for c in cve_ids if c not in nvd_cache or force_refresh]

    for idx, cve in enumerate(cve_ids):
        needs_network = cve in uncached
        fetch_nvd_details(cve, nvd_cache, force_refresh)

        if progress_callback and cve_ids:
            frac = 0.2 + 0.8 * ((idx + 1) / len(cve_ids))
            progress_callback(frac, f"NVD lookup {idx + 1}/{len(cve_ids)}: {cve}")

        if needs_network and idx < len(cve_ids) - 1:
            time.sleep(NVD_DELAY_SECONDS)

    _save_cache(NVD_CACHE, nvd_cache)

    # --- stitch everything onto the findings ---
    for f in findings:
        if not f.cve_id:
            f.enrichment_notes.append("No CVE -- scored on scanner severity only")
            continue

        nvd = nvd_cache.get(f.cve_id, {})
        f.cvss_score = nvd.get("cvss")
        f.cvss_vector = nvd.get("vector", "")
        f.nvd_description = nvd.get("description", "")

        epss = epss_scores.get(f.cve_id)
        if epss:
            f.epss_probability = epss["probability"]
            f.epss_percentile = epss["percentile"]

        if f.cve_id in kev_catalog:
            f.in_kev = True
            f.kev_date_added = kev_catalog[f.cve_id]
            f.enrichment_notes.append("Listed in CISA KEV -- known to be exploited")

        if f.cvss_score is None:
            f.enrichment_notes.append("NVD had no CVSS score for this CVE")

    return findings
