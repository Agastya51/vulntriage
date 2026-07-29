"""
Command-line runner
-------------------
Same pipeline as the dashboard, but in the terminal. Useful for checking that
enrichment works before you worry about the UI, and for seeing the approval
gate behave without Streamlit in the way.

    python run_cli.py                      # uses the bundled sample scan
    python run_cli.py path/to/scan.csv     # your own file(s)
    python run_cli.py a.csv b.csv --auto   # auto-approve everything (no prompts)
"""

import sys
import uuid
from pathlib import Path

import graph as G
from agents import reporting, scoring


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    auto_approve = "--auto" in sys.argv

    if args:
        scan_paths = args
    else:
        sample = Path(__file__).parent / "data" / "sample_scan.csv"
        if not sample.exists():
            from generate_sample_data import generate
            generate()
        scan_paths = [str(sample)]
        print(f"No file given — using sample scan: {sample.name}\n")

    thread_id = str(uuid.uuid4())
    g = G.build_graph()

    print("Running pipeline…")
    print("  (first run on unseen CVEs is slow — NVD rate-limits to ~5 req/30s)\n")

    result, payload = G.run_until_approval(g, scan_paths, thread_id)

    # ---------------------------------------------------------------- summary
    s = result.get("summary", {})
    print("=" * 66)
    print("SUMMARY")
    print("=" * 66)
    print(f"  Findings      : {s.get('total', 0)}")
    print(f"  Unique CVEs   : {s.get('unique_cves', 0)}")
    print(f"  Hosts         : {s.get('hosts', 0)}")
    print(f"  In CISA KEV   : {s.get('in_kev', 0)}  <- actively exploited")
    print()
    print(f"  Critical {s.get('critical', 0)}  |  High {s.get('high', 0)}"
          f"  |  Medium {s.get('medium', 0)}  |  Low {s.get('low', 0)}")
    print()

    # ------------------------------------------------------------- top table
    rows = result.get("table_rows", [])[:15]
    if rows:
        print("=" * 66)
        print("TOP FINDINGS")
        print("=" * 66)
        print(f"{'PRIORITY':<10}{'SCORE':>7}  {'CVE':<18}{'CVSS':>5}{'EPSS%':>8}  {'KEV':<5}ASSET")
        print("-" * 66)
        for r in rows:
            cvss = f"{r['CVSS']:.1f}" if r["CVSS"] is not None else "  —"
            epss = f"{r['EPSS %']:.2f}" if r["EPSS %"] is not None else "   —"
            print(f"{r['Priority']:<10}{r['Score']:>7.1f}  {r['CVE']:<18}{cvss:>5}{epss:>8}  "
                  f"{r['In KEV']:<5}{r['Host']}:{r['Port']}")
        print()

    # ------------------------------------------------------- approval gate
    if payload is None:
        print("Nothing needed review.")
        return

    print("=" * 66)
    print(f"APPROVAL GATE — {payload['count']} ticket(s) drafted")
    print("=" * 66)
    print("The graph is paused. Nothing is filed until you decide.\n")

    decisions = {}

    for i, t in enumerate(payload["tickets"], 1):
        kev = "  [ACTIVELY EXPLOITED]" if t["in_kev"] else ""
        print(f"\n--- {i}/{payload['count']} ---{kev}")
        print(t["text"])

        if auto_approve:
            decisions[t["label"]] = True
            print(">> auto-approved")
        else:
            ans = input("Approve this ticket? [y/N] ").strip().lower()
            decisions[t["label"]] = ans in ("y", "yes")

    final = G.resume_with_decisions(g, decisions, thread_id)

    print()
    print("=" * 66)
    print(f"DONE — {len(final.get('approved', []))} approved, "
          f"{len(final.get('rejected', []))} rejected")
    print("=" * 66)
    print("(A production build would file the approved ones. This stops here.)")


if __name__ == "__main__":
    main()
