"""
Scoring agent.

The tests that matter most here are the ordering ones. The exact weights are a
judgement call and may change, but the *relationships* they encode must hold:
an actively exploited medium must outrank an unexploited critical, or the whole
premise of the project is wrong.
"""

import pytest

from agents import scoring


class TestComponents:

    def test_cvss_normalised_to_unit_interval(self, finding_factory):
        assert scoring._severity_component(finding_factory(cvss_score=10.0)) == 1.0
        assert scoring._severity_component(finding_factory(cvss_score=5.0)) == 0.5
        assert scoring._severity_component(finding_factory(cvss_score=0.0)) == 0.0

    def test_falls_back_to_scanner_severity_without_cvss(self, finding_factory):
        crit = scoring._severity_component(
            finding_factory(cvss_score=None, raw_severity="Critical"))
        low = scoring._severity_component(
            finding_factory(cvss_score=None, raw_severity="Low"))
        assert crit > low

    def test_missing_epss_contributes_nothing(self, finding_factory):
        assert scoring._likelihood_component(
            finding_factory(epss_probability=None)) == 0.0

    def test_epss_curve_lifts_small_values(self, finding_factory):
        """
        EPSS is heavily skewed toward zero. The sqrt exists so a 0.04 -- which is
        genuinely notable -- doesn't get flattened against a 0.0001.
        """
        small = scoring._likelihood_component(finding_factory(epss_probability=0.04))
        assert small > 0.04, "sqrt should lift small probabilities"
        assert small < 1.0

    def test_epss_component_is_monotonic(self, finding_factory):
        vals = [scoring._likelihood_component(finding_factory(epss_probability=p))
                for p in (0.001, 0.01, 0.1, 0.5, 0.9)]
        assert vals == sorted(vals)

    def test_kev_is_binary(self, finding_factory):
        assert scoring._confirmed_component(finding_factory(in_kev=True)) == 1.0
        assert scoring._confirmed_component(finding_factory(in_kev=False)) == 0.0


class TestBands:

    @pytest.mark.parametrize("cvss,epss,kev,expected", [
        (10.0, 0.9, True, "critical"),
        (9.8, 0.5, True, "critical"),
        (5.0, 0.001, False, "medium"),
        (1.0, 0.0, False, "low"),
    ])
    def test_band_assignment(self, finding_factory, cvss, epss, kev, expected):
        f = scoring.score_finding(
            finding_factory(cvss_score=cvss, epss_probability=epss, in_kev=kev))
        assert f.priority == expected

    def test_score_stays_in_range(self, finding_factory):
        hi = scoring.score_finding(
            finding_factory(cvss_score=10.0, epss_probability=1.0, in_kev=True))
        lo = scoring.score_finding(
            finding_factory(cvss_score=0.0, epss_probability=0.0, in_kev=False))
        assert hi.priority_score == 100.0
        assert lo.priority_score == 0.0


class TestTheCoreThesis:
    """If these break, the project's central claim is no longer true."""

    def test_exploited_medium_beats_unexploited_critical(self, finding_factory):
        exploited = scoring.score_finding(finding_factory(
            cve_id="CVE-EXPLOITED", cvss_score=6.5,
            epss_probability=0.85, in_kev=True))

        theoretical = scoring.score_finding(finding_factory(
            cve_id="CVE-THEORETICAL", cvss_score=9.8,
            epss_probability=0.0001, in_kev=False))

        assert exploited.priority_score > theoretical.priority_score, (
            "a vulnerability being actively exploited must outrank a higher-CVSS "
            "one that nobody has ever used -- that is the whole point of the tool"
        )

    def test_kev_membership_breaks_a_tie(self, finding_factory):
        base = dict(cvss_score=7.0, epss_probability=0.1)
        in_kev = scoring.score_finding(finding_factory(in_kev=True, **base))
        not_kev = scoring.score_finding(finding_factory(in_kev=False, **base))
        assert in_kev.priority_score > not_kev.priority_score

    def test_epss_separates_equal_cvss(self, finding_factory):
        likely = scoring.score_finding(
            finding_factory(cvss_score=7.5, epss_probability=0.7, in_kev=False))
        unlikely = scoring.score_finding(
            finding_factory(cvss_score=7.5, epss_probability=0.001, in_kev=False))
        assert likely.priority_score > unlikely.priority_score


class TestSorting:

    def test_sorted_worst_first(self, finding_factory):
        findings = [
            finding_factory(cve_id="LOW", cvss_score=2.0, epss_probability=0.0),
            finding_factory(cve_id="CRIT", cvss_score=10.0, epss_probability=0.9, in_kev=True),
            finding_factory(cve_id="MED", cvss_score=5.5, epss_probability=0.02),
        ]
        ordered = scoring.score_all(findings)
        assert [f.cve_id for f in ordered] == ["CRIT", "MED", "LOW"]

    def test_scores_descend(self, finding_factory):
        findings = [
            finding_factory(cve_id=f"CVE-{i}", cvss_score=float(i), epss_probability=i / 10)
            for i in range(1, 10)
        ]
        scores = [f.priority_score for f in scoring.score_all(findings)]
        assert scores == sorted(scores, reverse=True)


class TestExplanation:

    def test_mentions_every_component(self, finding_factory):
        text = scoring.explain_score(scoring.score_finding(finding_factory(
            cvss_score=9.8, epss_probability=0.5, in_kev=True,
            kev_date_added="2021-12-10")))
        assert "CVSS" in text
        assert "EPSS" in text
        assert "KEV" in text

    def test_handles_missing_data_without_crashing(self, finding_factory):
        text = scoring.explain_score(scoring.score_finding(finding_factory(
            cvss_score=None, epss_probability=None, in_kev=False)))
        assert "no CVSS" in text
        assert "no EPSS" in text
