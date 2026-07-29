"""
The graph — node wiring, and the behaviour of the approval gate.

The gate tests are the ones worth having. `interrupt()` is the least obvious
part of the system, and the property that matters most is that resuming does
*not* re-run enrichment: that agent makes dozens of rate-limited network calls,
so re-running it on every button click would make the tool unusable.
"""

import os
import uuid

import pytest

os.environ["VULNTRIAGE_FORCE_TFIDF"] = "1"

import graph as G  # noqa: E402
from agents import enrichment  # noqa: E402


ENRICH_CALLS = []


@pytest.fixture(autouse=True)
def stub_enrichment(monkeypatch):
    """
    Replace the network-calling agent with a deterministic stub, and count how
    many times it runs so tests can assert it doesn't repeat.
    """
    ENRICH_CALLS.clear()

    def fake_enrich(findings, progress_callback=None, force_refresh=False):
        ENRICH_CALLS.append(len(findings))
        for i, f in enumerate(findings):
            if not f.cve_id:
                continue
            f.cvss_score = 9.8 if i % 3 == 0 else 5.5
            f.epss_probability = 0.85 if i % 3 == 0 else 0.002
            f.in_kev = (i % 3 == 0)
            f.kev_date_added = "2021-12-10" if f.in_kev else None
        return findings

    monkeypatch.setattr(enrichment, "enrich", fake_enrich)


@pytest.fixture
def sample_csv(tmp_path):
    csv = tmp_path / "scan.csv"
    csv.write_text(
        "CVE,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also\n"
        "CVE-2021-44228,Critical,10.0.0.1,tcp,8080,Apache Log4j RCE,s,d,Upgrade Log4j,\n"
        "CVE-2017-0144,Critical,10.0.0.2,tcp,445,Windows SMBv1 MS17-010,s,d,Patch,\n"
        "CVE-2016-2183,Medium,10.0.0.3,tcp,443,SSL SWEET32,s,d,Disable 3DES,\n"
        "CVE-2023-48795,Medium,10.0.0.4,tcp,22,SSH Terrapin,s,d,Upgrade OpenSSH,\n"
        ",None,10.0.0.1,tcp,0,Scan Information,s,d,n/a,\n",
        encoding="utf-8",
    )
    return str(csv)


class TestPipeline:

    def test_runs_and_pauses_at_the_gate(self, sample_csv):
        g = G.build_graph()
        result, payload = G.run_until_approval(g, [sample_csv], str(uuid.uuid4()))

        assert payload is not None, "graph should suspend at the approval gate"
        assert payload["type"] == "approval_required"
        assert payload["count"] > 0
        assert result["findings"]

    def test_informational_rows_never_reach_the_report(self, sample_csv):
        g = G.build_graph()
        result, _ = G.run_until_approval(g, [sample_csv], str(uuid.uuid4()))
        assert all(f.name != "Scan Information" for f in result["findings"])

    def test_every_stage_populates_its_fields(self, sample_csv):
        g = G.build_graph()
        result, _ = G.run_until_approval(g, [sample_csv], str(uuid.uuid4()))

        f = result["findings"][0]
        assert f.host and f.name                       # ingestion
        assert f.cvss_score is not None                # enrichment
        assert f.priority in {"critical", "high", "medium", "low"}   # scoring
        assert result["summary"]["total"] > 0          # reporting

    def test_tickets_carry_grounded_remediation(self, sample_csv):
        g = G.build_graph()
        _, payload = G.run_until_approval(g, [sample_csv], str(uuid.uuid4()))
        assert any("Retrieved guidance" in t["text"] for t in payload["tickets"])


class TestApprovalGate:

    def test_decisions_are_honoured(self, sample_csv):
        thread = str(uuid.uuid4())
        g = G.build_graph()
        _, payload = G.run_until_approval(g, [sample_csv], thread)

        labels = [t["label"] for t in payload["tickets"]]
        decisions = {label: (i == 0) for i, label in enumerate(labels)}

        final = G.resume_with_decisions(g, decisions, thread)

        assert len(final["approved"]) == 1
        assert len(final["rejected"]) == len(labels) - 1
        assert final["approved"][0].label == labels[0]

    def test_rejecting_everything_is_allowed(self, sample_csv):
        thread = str(uuid.uuid4())
        g = G.build_graph()
        _, payload = G.run_until_approval(g, [sample_csv], thread)

        final = G.resume_with_decisions(
            g, {t["label"]: False for t in payload["tickets"]}, thread)

        assert final["approved"] == []
        assert len(final["rejected"]) == payload["count"]

    def test_approved_flag_written_back_to_findings(self, sample_csv):
        thread = str(uuid.uuid4())
        g = G.build_graph()
        _, payload = G.run_until_approval(g, [sample_csv], thread)

        decisions = {t["label"]: (i == 0) for i, t in enumerate(payload["tickets"])}
        final = G.resume_with_decisions(g, decisions, thread)

        assert all(f.approved is True for f in final["approved"])
        assert all(f.approved is False for f in final["rejected"])

    def test_resume_does_not_rerun_enrichment(self, sample_csv):
        """
        The reason this is a graph and not a plain function. Enrichment is
        rate-limited and slow; resuming must pick up after it, not before.
        """
        thread = str(uuid.uuid4())
        g = G.build_graph()
        _, payload = G.run_until_approval(g, [sample_csv], thread)

        assert len(ENRICH_CALLS) == 1

        G.resume_with_decisions(
            g, {t["label"]: True for t in payload["tickets"]}, thread)

        assert len(ENRICH_CALLS) == 1, "enrichment must not run again on resume"

    def test_threads_are_isolated(self, sample_csv):
        """Two concurrent reviews must not see each other's state."""
        g = G.build_graph()
        t1, t2 = str(uuid.uuid4()), str(uuid.uuid4())

        _, p1 = G.run_until_approval(g, [sample_csv], t1)
        _, p2 = G.run_until_approval(g, [sample_csv], t2)

        final1 = G.resume_with_decisions(
            g, {t["label"]: True for t in p1["tickets"]}, t1)
        final2 = G.resume_with_decisions(
            g, {t["label"]: False for t in p2["tickets"]}, t2)

        assert len(final1["approved"]) == p1["count"]
        assert final2["approved"] == []

    def test_nothing_is_filed_without_a_decision(self, sample_csv):
        """
        The safety property: after the graph suspends, no finding is marked
        approved until a human actually resumes it.
        """
        g = G.build_graph()
        result, payload = G.run_until_approval(g, [sample_csv], str(uuid.uuid4()))

        assert payload is not None
        assert all(f.approved is None for f in result["findings"])
