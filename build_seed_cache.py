"""
Build the seed cache
--------------------
Run this once on your own machine before deploying:

    python build_seed_cache.py

It queries the three feeds for every CVE in the sample scan and writes the
answers into data/seed_cache/, which is committed to the repo. A hosted instance
then serves its first visitor instantly instead of making them wait out an NVD
crawl.

Takes a couple of minutes the first time -- NVD rate-limits anonymous callers to
roughly five requests per thirty seconds. Re-run it whenever you change the
sample scan.
"""

import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agents import enrichment, ingestion  # noqa: E402

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "data" / "sample_scan.csv"
SEED_DIR = ROOT / "data" / "seed_cache"
CACHE_DIR = ROOT / "cache"


def main():
    if not SAMPLE.exists():
        print("No sample scan found. Run: python generate_sample_data.py")
        return 1

    findings = ingestion.ingest(SAMPLE)
    cves = sorted({f.cve_id for f in findings if f.cve_id})
    print(f"Sample scan has {len(cves)} unique CVEs.\n")

    def report(fraction, message):
        print(f"  [{fraction * 100:3.0f}%] {message}")

    enrichment.enrich(findings, progress_callback=report)

    SEED_DIR.mkdir(parents=True, exist_ok=True)

    copied = []
    for name in ("nvd.json", "epss.json", "kev.json"):
        src = CACHE_DIR / name
        if not src.exists():
            print(f"\n  warning: {name} was never written — skipping")
            continue

        if name == "kev.json":
            # The full KEV catalogue is ~1400 entries and most are irrelevant
            # here. Keep only what the sample scan actually needs so the repo
            # stays small.
            full = json.loads(src.read_text())
            trimmed = {k: v for k, v in full.items() if k in cves}
            (SEED_DIR / name).write_text(json.dumps(trimmed, indent=2))
            print(f"\n  {name}: trimmed {len(full)} → {len(trimmed)} entries")
        else:
            shutil.copy(src, SEED_DIR / name)
            print(f"\n  {name}: {len(json.loads(src.read_text()))} entries")

        copied.append(name)

    if not copied:
        print("\nNothing was cached. Check your network connection.")
        return 1

    total = sum((SEED_DIR / n).stat().st_size for n in copied)
    print(f"\nWrote {len(copied)} files to data/seed_cache/ ({total / 1024:.0f} KB)")
    print("Commit that directory — a deployed instance will use it on first run.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
