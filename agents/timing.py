"""
How long is this going to take?
-------------------------------
The honest answer depends almost entirely on how many CVEs we've never seen
before, because NVD rate-limits anonymous callers to roughly five requests per
thirty seconds and everything else in the pipeline is effectively instant.

Being able to say "about ninety seconds, twelve of these are new" up front is
the difference between a wait that feels broken and one that feels expected.
"""

import json
from pathlib import Path

CACHE_DIR = Path(__file__).resolve().parent.parent / "cache"
NVD_CACHE = CACHE_DIR / "nvd.json"

SECONDS_PER_UNCACHED_CVE = 6.5   # matches NVD_DELAY_SECONDS in enrichment.py
FIXED_OVERHEAD = 4               # the two bulk feed calls


def estimate(findings: list) -> dict:
    """
    Returns {"total", "cached", "uncached", "seconds", "phrase"}.

    seconds is deliberately a slight over-estimate. A run that finishes early
    feels fine; one that overruns its own estimate feels broken.
    """
    cve_ids = {f.cve_id for f in findings if f.cve_id}

    cached_ids = set()
    if NVD_CACHE.exists():
        try:
            cached_ids = set(json.loads(NVD_CACHE.read_text()).keys())
        except (json.JSONDecodeError, OSError):
            pass

    uncached = cve_ids - cached_ids
    seconds = int(FIXED_OVERHEAD + len(uncached) * SECONDS_PER_UNCACHED_CVE)

    return {
        "total": len(cve_ids),
        "cached": len(cve_ids & cached_ids),
        "uncached": len(uncached),
        "seconds": seconds,
        "phrase": _phrase(seconds),
    }


def _phrase(seconds: int) -> str:
    if seconds < 12:
        return "a few seconds"
    if seconds < 90:
        return f"about {int(round(seconds / 10.0) * 10)} seconds"
    minutes = seconds / 60
    if minutes < 1.6:
        return "about a minute"
    return f"about {int(round(minutes))} minutes"
