"""Reporting agent — table shape, ticket contents, threshold behaviour."""

import pytest

from agents import reporting, scoring


@pytest.fixture
def scored(finding_factory):
    findings = [
        finding_factory(cve_id="CVE-2021-44228", host="10.0.0.1", port="8080",
                        name="Log4Shell", cvss_score=10.0,
                        epss_probability=0.97, in_kev=True,
                        kev_date_added="2021-12-10",
                        scanner_solution="Upgrade Log4j to 2.17.1"),
        finding_factory(cve_id="CVE-2016-2183", host="10.0.0.2", port="443",
                        name="SWEET32", cvss_score=7.5,
                        epss_probability=0.02, in_kev=False),
        finding_factory(cve_id=None, host="10.0.0.3", port="80",
                        name="Directory Listing", cvss_score=None,
                        raw_severity="Low", epss_probability=None),
    ]
    return scoring.score_all(findings)


class TestTable:

    def test_row_per_finding(self, scored):
        assert len(reporting.build_report_rows(scored)) == len(scored)

    def test_sorted_worst_first(self, scored):
        scores = [r["Score"] for r in reporting.build_report_rows(scored)]
        assert scores == sorted(scores, reverse=True)

    def test_missing_cve_shown_as_dash_not_none(self, scored):
        rows = reporting.build_report_rows(scored)
        no_cve = next(r for r in rows if r["Finding"] == "Directory Listing")
        assert no_cve["CVE"] == "—"

    def test_epss_rendered_as_percent(self, scored):
        rows = reporting.build_report_rows(scored)
        log4j = next(r for r in rows if r["CVE"] == "CVE-2021-44228")
        assert log4j["EPSS %"] == pytest.approx(97.0, abs=0.1)

    def test_dataframe_accepts_rows_or_findings(self, scored):
        from_findings = reporting.build_report_table(scored)
        from_rows = reporting.build_report_table(reporting.build_report_rows(scored))
        assert list(from_findings.columns) == list(from_rows.columns)
        assert len(from_findings) == len(from_rows)

    def test_empty_input_is_safe(self):
        assert reporting.build_report_rows([]) == []
        assert reporting.build_report_table([]).empty


class TestSummary:

    def test_counts(self, scored):
        s = reporting.summary_counts(scored)
        assert s["total"] == 3
        assert s["unique_cves"] == 2       # one finding has no CVE
        assert s["hosts"] == 3
        assert s["in_kev"] == 1

    def test_bands_sum_to_total(self, scored):
        s = reporting.summary_counts(scored)
        assert s["critical"] + s["high"] + s["medium"] + s["low"] == s["total"]


class TestTickets:

    def test_only_top_bands_get_tickets(self, scored):
        queued = reporting.prepare_tickets(scored)
        assert all(f.priority in {"critical", "high"} for f in queued)

    def test_ticket_contains_the_decision_inputs(self, scored):
        ticket = reporting.prepare_tickets(scored)[0].ticket_text
        for expected in ("Composite risk score", "CVSS", "EPSS", "KEV",
                         "SUGGESTED REMEDIATION"):
            assert expected in ticket

    def test_ticket_states_it_needs_approval(self, scored):
        ticket = reporting.prepare_tickets(scored)[0].ticket_text
        assert "approval" in ticket.lower()

    def test_missing_kev_date_does_not_print_none(self, finding_factory):
        f = scoring.score_finding(finding_factory(
            cvss_score=9.0, epss_probability=0.5, in_kev=True, kev_date_added=None))
        assert "None" not in reporting.draft_ticket(f)

    def test_research_summary_is_not_overwritten(self, finding_factory):
        """prepare_tickets must defer to whatever the research agent produced."""
        f = scoring.score_finding(finding_factory(
            cvss_score=9.8, epss_probability=0.9, in_kev=True))
        f.remediation_summary = "GROUNDED TEXT FROM THE KB"
        f.research_sources = [{"title": "T", "file": "log4j.md", "score": 0.4}]

        reporting.prepare_tickets([f])

        assert f.remediation_summary == "GROUNDED TEXT FROM THE KB"
        assert "log4j.md" in f.ticket_text

    def test_falls_back_when_research_did_not_run(self, finding_factory):
        f = scoring.score_finding(finding_factory(
            cvss_score=9.8, epss_probability=0.9, in_kev=True,
            scanner_solution="Apply the vendor patch"))
        f.remediation_summary = None

        reporting.prepare_tickets([f])

        assert "Apply the vendor patch" in f.remediation_summary
