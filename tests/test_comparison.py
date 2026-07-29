"""
Comparison agent.

These tests protect the project's headline claim. If the comparison stops
detecting that exploit data reorders the queue, either the scoring changed or
the comparison broke — and either way the tool is no longer saying anything
interesting.
"""

import pytest

from agents import comparison, scoring


@pytest.fixture
def reordering_set(finding_factory):
    """
    A deliberately constructed set where severity and real risk disagree.

    'BURIED' has a mediocre CVSS but is actively exploited.
    'INFLATED' has the highest CVSS and has never been exploited.
    """
    findings = [
        finding_factory(cve_id="CVE-INFLATED", host="10.0.0.1",
                        cvss_score=9.8, epss_probability=0.0001, in_kev=False),
        finding_factory(cve_id="CVE-MIDDLE-A", host="10.0.0.2",
                        cvss_score=8.5, epss_probability=0.01, in_kev=False),
        finding_factory(cve_id="CVE-MIDDLE-B", host="10.0.0.3",
                        cvss_score=8.0, epss_probability=0.005, in_kev=False),
        finding_factory(cve_id="CVE-MIDDLE-C", host="10.0.0.4",
                        cvss_score=7.5, epss_probability=0.002, in_kev=False),
        finding_factory(cve_id="CVE-BURIED", host="10.0.0.5",
                        cvss_score=6.1, epss_probability=0.94, in_kev=True,
                        kev_date_added="2021-11-03"),
    ]
    return scoring.score_all(findings)


class TestRanking:

    def test_one_row_per_finding(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        assert len(result["rows"]) == len(reordering_set)

    def test_both_rankings_are_dense_and_complete(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        n = len(reordering_set)
        assert sorted(r["baseline_rank"] for r in result["rows"]) == list(range(1, n + 1))
        assert sorted(r["composite_rank"] for r in result["rows"]) == list(range(1, n + 1))

    def test_baseline_orders_by_cvss(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        by_baseline = sorted(result["rows"], key=lambda r: r["baseline_rank"])
        assert by_baseline[0]["label"] == "CVE-INFLATED"

    def test_delta_sign_convention(self, reordering_set):
        """Positive delta means the finding moved up the queue."""
        result = comparison.compare_rankings(reordering_set)
        for r in result["rows"]:
            assert r["delta"] == r["baseline_rank"] - r["composite_rank"]


class TestTheClaim:

    def test_exploited_finding_is_promoted(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        buried = next(r for r in result["rows"] if r["label"] == "CVE-BURIED")
        assert buried["delta"] > 0
        assert buried["composite_rank"] == 1

    def test_unexploited_high_cvss_is_demoted(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        inflated = next(r for r in result["rows"] if r["label"] == "CVE-INFLATED")
        assert inflated["delta"] < 0

    def test_promoted_and_demoted_are_disjoint(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        promoted = {r["label"] for r in result["promoted"]}
        demoted = {r["label"] for r in result["demoted"]}
        assert not (promoted & demoted)

    def test_biggest_is_the_largest_upward_move(self, reordering_set):
        result = comparison.compare_rankings(reordering_set)
        if result["promoted"]:
            assert result["biggest"]["delta"] == max(
                r["delta"] for r in result["promoted"])


class TestAgreement:
    """When the two orderings agree, the comparison must say so plainly."""

    def test_no_movement_when_signals_align(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id=f"CVE-{i}", host=f"10.0.0.{i}",
                            cvss_score=10.0 - i, epss_probability=0.9 - i * 0.1,
                            in_kev=False)
            for i in range(5)
        ])
        result = comparison.compare_rankings(findings)
        assert all(r["delta"] == 0 for r in result["rows"])
        assert result["stats"]["top10_displaced"] == 0

    def test_headline_states_agreement(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id=f"CVE-{i}", host=f"10.0.0.{i}",
                            cvss_score=10.0 - i, epss_probability=0.9 - i * 0.1)
            for i in range(5)
        ])
        text = comparison.headline(comparison.compare_rankings(findings))
        assert "agree" in text.lower()


class TestEdgeCases:

    def test_empty_input(self):
        result = comparison.compare_rankings([])
        assert result["rows"] == []
        assert result["biggest"] is None
        assert comparison.headline(result) == "Nothing to compare."

    def test_single_finding(self, finding_factory):
        findings = scoring.score_all([finding_factory(cvss_score=7.0)])
        result = comparison.compare_rankings(findings)
        assert len(result["rows"]) == 1
        assert result["rows"][0]["delta"] == 0

    def test_findings_without_cvss_are_ranked_by_severity(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id=None, name="No CVSS crit", cvss_score=None,
                            raw_severity="Critical"),
            finding_factory(cve_id=None, name="No CVSS low", cvss_score=None,
                            raw_severity="Low"),
        ])
        result = comparison.compare_rankings(findings)
        by_baseline = sorted(result["rows"], key=lambda r: r["baseline_rank"])
        assert by_baseline[0]["name"] == "No CVSS crit"

    def test_top_lists_respect_limit(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id=f"CVE-{i}", cvss_score=float(i % 10) + 0.5)
            for i in range(30)
        ])
        result = comparison.compare_rankings(findings, top_n=5)
        assert len(result["top_rows"]) == 5
        assert len(result["top_baseline_rows"]) == 5


class TestLadderRendering:

    def test_produces_valid_svg(self, reordering_set):
        import ui
        svg = ui.rank_ladder(comparison.compare_rankings(reordering_set))
        assert svg.startswith("<svg")
        assert svg.endswith("</svg>")
        assert "CVE-BURIED" in svg

    def test_empty_comparison_does_not_crash(self):
        import ui
        assert "Nothing to compare" in ui.rank_ladder(comparison.compare_rankings([]))

    def test_escapes_markup_in_labels(self, finding_factory):
        import ui
        findings = scoring.score_all([
            finding_factory(cve_id=None, name="<script>alert(1)</script>",
                            cvss_score=9.0)])
        svg = ui.rank_ladder(comparison.compare_rankings(findings))
        assert "<script>" not in svg
        assert "&lt;script&gt;" in svg
