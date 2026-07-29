"""
Scoring agent
-------------
Turns three separate signals into one number you can sort by.

Why not just use CVSS? Because CVSS answers "how bad would this be if someone
exploited it" and says nothing about "is anyone actually exploiting it".
Most CVEs are never exploited at all, so a queue sorted by CVSS alone sends you
chasing scary-looking bugs nobody is using while a boring-looking one is being
actively abused.

So the composite is:

    score = 50 * severity_part          (how bad if exploited     -> CVSS)
          + 35 * likelihood_part        (will it be exploited     -> EPSS)
          + 15 * confirmed_part         (is it exploited NOW      -> CISA KEV)

Weights are a judgement call, not a standard. They're in one dict below so you
can defend and adjust them. The important, defensible part is *which* signals
go in, not the exact split.
"""

WEIGHTS = {
    "cvss": 50.0,   # impact if exploited
    "epss": 35.0,   # predicted likelihood of exploitation
    "kev": 15.0,    # confirmed in-the-wild exploitation
}

# Used when there's no CVE at all (misconfigurations, weak ciphers, etc.)
SEVERITY_FALLBACK = {
    "critical": 9.0,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.5,
}

# Where we cut the sorted list into buckets
BANDS = [
    (75.0, "critical"),
    (50.0, "high"),
    (25.0, "medium"),
    (0.0, "low"),
]


def _severity_component(finding) -> float:
    """CVSS 0-10 normalised to 0-1. Falls back to scanner severity."""
    if finding.cvss_score is not None:
        return min(finding.cvss_score, 10.0) / 10.0

    fallback = SEVERITY_FALLBACK.get(finding.raw_severity.lower(), 0.5)
    return fallback / 10.0


def _likelihood_component(finding) -> float:
    """
    EPSS is already 0-1, but it's heavily skewed: the vast majority of CVEs sit
    under 0.05, so using it raw would make this term almost always ~0 and waste
    the signal. Taking a square root spreads the low end out so a 0.04 (which
    is genuinely notable) doesn't get flattened against a 0.001.
    """
    if finding.epss_probability is None:
        return 0.0
    return finding.epss_probability ** 0.5


def _confirmed_component(finding) -> float:
    """Binary: on CISA's actively-exploited list or not."""
    return 1.0 if finding.in_kev else 0.0


def score_finding(finding):
    """Attach priority_score (0-100) and priority (band name) to one finding."""
    raw = (
        WEIGHTS["cvss"] * _severity_component(finding)
        + WEIGHTS["epss"] * _likelihood_component(finding)
        + WEIGHTS["kev"] * _confirmed_component(finding)
    )

    finding.priority_score = round(raw, 1)

    for threshold, band in BANDS:
        if finding.priority_score >= threshold:
            finding.priority = band
            break

    return finding


def score_all(findings: list) -> list:
    """Score every finding, then return them sorted worst-first."""
    for f in findings:
        score_finding(f)

    band_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(
        findings,
        key=lambda f: (band_order.get(f.priority, 9), -f.priority_score),
    )


def explain_score(finding) -> str:
    """
    Plain-English breakdown of how one score was reached.
    Shown in the UI so the number isn't a black box -- useful in an interview
    and useful for whoever has to act on the ticket.
    """
    sev = _severity_component(finding)
    lik = _likelihood_component(finding)
    con = _confirmed_component(finding)

    lines = [f"Composite score: {finding.priority_score}/100  ->  {finding.priority.upper()}", ""]

    if finding.cvss_score is not None:
        lines.append(
            f"  Impact (CVSS {finding.cvss_score}/10)"
            f"  -> {WEIGHTS['cvss'] * sev:.1f} of {WEIGHTS['cvss']:.0f} pts"
        )
    else:
        lines.append(
            f"  Impact (no CVSS; scanner said '{finding.raw_severity}')"
            f"  -> {WEIGHTS['cvss'] * sev:.1f} of {WEIGHTS['cvss']:.0f} pts"
        )

    if finding.epss_probability is not None:
        pct = finding.epss_probability * 100
        lines.append(
            f"  Likelihood (EPSS {pct:.2f}% chance in next 30 days)"
            f"  -> {WEIGHTS['epss'] * lik:.1f} of {WEIGHTS['epss']:.0f} pts"
        )
    else:
        lines.append(f"  Likelihood (no EPSS data)  -> 0.0 of {WEIGHTS['epss']:.0f} pts")

    if finding.in_kev:
        lines.append(
            f"  Confirmed exploitation (CISA KEV, added {finding.kev_date_added})"
            f"  -> {WEIGHTS['kev'] * con:.1f} of {WEIGHTS['kev']:.0f} pts"
        )
    else:
        lines.append(f"  Confirmed exploitation (not in CISA KEV)  -> 0.0 of {WEIGHTS['kev']:.0f} pts")

    return "\n".join(lines)
