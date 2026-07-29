"""
Comparison
----------
The project's claim is that ranking by severity alone puts the wrong things at
the top of the queue. This module makes that claim checkable: it ranks the same
findings twice -- once the way a scanner would, once the way we do -- and
reports what moved.

The severity-only baseline mirrors how most teams actually triage: sort by CVSS
descending, break ties on the scanner's own severity label. No exploit data
involved, because that's the point of the comparison.
"""

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BAND_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _baseline_key(finding):
    """
    Sort key for 'what a scanner would tell you'. Higher CVSS first; findings
    with no CVSS fall back to their severity label.
    """
    if finding.cvss_score is not None:
        return (0, -finding.cvss_score, finding.name)
    return (1, SEVERITY_RANK.get(finding.raw_severity.lower(), 9), finding.name)


def _composite_key(finding):
    return (BAND_RANK.get(finding.priority, 9), -finding.priority_score, finding.name)


def compare_rankings(findings: list, top_n: int = 12) -> dict:
    """
    Rank twice and diff.

    Returns a dict with:
        rows        one entry per finding, with both ranks and the delta
        top_rows    just the top_n by composite rank, for display
        promoted    findings that moved up by more than a trivial amount
        demoted     findings that moved down
        biggest     the single largest upward move, or None
        stats       headline numbers
    """
    if not findings:
        return {"rows": [], "top_rows": [], "top_baseline_rows": [],
                "promoted": [], "demoted": [], "biggest": None, "stats": {}}

    baseline = sorted(findings, key=_baseline_key)
    composite = sorted(findings, key=_composite_key)

    baseline_rank = {id(f): i + 1 for i, f in enumerate(baseline)}
    composite_rank = {id(f): i + 1 for i, f in enumerate(composite)}

    rows = []
    for f in composite:
        old = baseline_rank[id(f)]
        new = composite_rank[id(f)]
        rows.append({
            "finding": f,
            "label": f.cve_id or f.name,
            "host": f"{f.host}:{f.port}",
            "name": f.name,
            "baseline_rank": old,
            "composite_rank": new,
            "delta": old - new,              # positive = moved up the queue
            "cvss": f.cvss_score,
            "epss": f.epss_probability,
            "in_kev": f.in_kev,
            "priority": f.priority,
            "score": f.priority_score,
        })

    # A shift of one or two places is noise from tie-breaking. Only count a move
    # as meaningful if it's larger than that.
    threshold = max(2, len(rows) // 20)

    promoted = sorted([r for r in rows if r["delta"] > threshold],
                      key=lambda r: -r["delta"])
    demoted = sorted([r for r in rows if r["delta"] < -threshold],
                     key=lambda r: r["delta"])

    # How many of the top 10 differ between the two orderings? This is the
    # number that actually matters -- it's the work you'd have done in the wrong
    # order.
    n = min(10, len(rows))
    top_baseline = {id(f) for f in baseline[:n]}
    top_composite = {id(f) for f in composite[:n]}
    displaced = len(top_composite - top_baseline)

    return {
        "rows": rows,
        "top_rows": rows[:top_n],
        "top_baseline_rows": sorted(rows, key=lambda r: r["baseline_rank"])[:top_n],
        "promoted": promoted,
        "demoted": demoted,
        "biggest": promoted[0] if promoted else None,
        "stats": {
            "total": len(rows),
            "moved": sum(1 for r in rows if r["delta"] != 0),
            "promoted": len(promoted),
            "demoted": len(demoted),
            "top10_displaced": displaced,
            "top10_size": n,
            "kev_in_top10": sum(1 for r in rows[:n] if r["in_kev"]),
        },
    }


def headline(comparison: dict) -> str:
    """One sentence stating what the reordering actually changed."""
    s = comparison.get("stats") or {}
    if not s:
        return "Nothing to compare."

    displaced = s["top10_displaced"]
    if displaced == 0:
        return (
            f"Both orderings agree on the top {s['top10_size']}. "
            "Exploit data confirmed the severity ranking here rather than changing it."
        )

    biggest = comparison.get("biggest")
    tail = ""
    if biggest:
        tail = (
            f" The largest move is {biggest['label']}, "
            f"#{biggest['baseline_rank']} by severity and "
            f"#{biggest['composite_rank']} once exploit data is included."
        )

    return (
        f"{displaced} of the top {s['top10_size']} change when exploit data is "
        f"included.{tail}"
    )
