"""
Research agent — chunking, retrieval routing, grounding honesty.

The routing tests are the valuable ones: they assert that a finding lands on the
right document. If someone edits the knowledge base and breaks a match, these
catch it.

All tests force the TF-IDF backend so they run identically on a machine without
sentence-transformers installed and don't download a model in CI.
"""

import os

import pytest

os.environ["VULNTRIAGE_FORCE_TFIDF"] = "1"

from agents import research  # noqa: E402


@pytest.fixture(scope="module")
def index():
    return research.RemediationIndex(prefer_semantic=False).build()


class TestChunking:

    def test_short_text_stays_whole(self):
        assert research._chunk("one two three", size=180) == ["one two three"]

    def test_long_text_is_split(self):
        chunks = research._chunk(" ".join(["word"] * 500), size=180, overlap=40)
        assert len(chunks) > 1

    def test_chunks_overlap(self):
        """Without overlap a fix instruction spanning a paragraph break is cut."""
        words = [f"w{i}" for i in range(300)]
        chunks = research._chunk(" ".join(words), size=100, overlap=30)
        first_tail = set(chunks[0].split()[-30:])
        second_head = set(chunks[1].split()[:30])
        assert first_tail & second_head, "consecutive chunks should share words"

    def test_no_content_lost(self):
        words = [f"w{i}" for i in range(250)]
        chunks = research._chunk(" ".join(words), size=100, overlap=20)
        assert set(words) <= {w for c in chunks for w in c.split()}


class TestFrontMatter:

    def test_parses_header_and_body(self):
        meta, body = research._parse_front_matter(
            "---\ntitle: A Title\napplies_to: CVE-2021-1\n---\n\n# Heading\nBody.")
        assert meta["title"] == "A Title"
        assert meta["applies_to"] == "CVE-2021-1"
        assert "# Heading" in body
        assert "title:" not in body

    def test_file_without_front_matter(self):
        meta, body = research._parse_front_matter("# Just a heading\nText.")
        assert meta == {}
        assert body.startswith("# Just a heading")


class TestKnowledgeBase:

    def test_loads_documents(self):
        records = research.load_documents()
        assert len(records) > 0
        assert {"text", "indexed_text", "source", "title"} <= set(records[0])

    def test_metadata_is_prepended_before_embedding(self):
        """
        A bare CVE ID appears once in the header and never in the body prose, so
        without this the ID matches almost nothing.
        """
        rec = next(r for r in research.load_documents() if r["source"] == "log4j.md")
        assert "CVE-2021-44228" in rec["indexed_text"]
        assert rec["text"] != rec["indexed_text"]


class TestRouting:
    """Each finding must reach the document that actually describes its fix."""

    @pytest.mark.parametrize("query,expected_doc", [
        ("CVE-2021-44228 Apache Log4j Remote Code Execution JNDI", "log4j.md"),
        ("CVE-2017-0144 Windows SMBv1 MS17-010 port 445", "smb.md"),
        ("CVE-2016-2115 SMB Signing Not Required", "smb.md"),
        ("CVE-2019-0708 Remote Desktop Services BlueKeep port 3389", "windows_rdp_netlogon.md"),
        ("CVE-2020-1472 Netlogon Zerologon domain controller", "windows_rdp_netlogon.md"),
        ("CVE-2016-2183 SSL Medium Strength Cipher SWEET32 3DES", "tls_ssl.md"),
        ("CVE-2014-0160 OpenSSL Heartbleed information disclosure", "tls_ssl.md"),
        ("CVE-2023-48795 SSH Terrapin prefix truncation port 22", "ssh.md"),
        ("CVE-2018-15473 OpenSSH username enumeration", "ssh.md"),
        ("CVE-1999-0517 SNMP default community string public", "network_services.md"),
        ("CVE-2022-22965 Spring Framework RCE Spring4Shell", "web_and_frameworks.md"),
    ])
    def test_query_reaches_right_document(self, index, query, expected_doc):
        assert index.search(query, k=1)[0]["source"] == expected_doc

    def test_results_ranked_by_score(self, index):
        hits = index.search("SSH key exchange algorithms", k=4)
        scores = [h["score"] for h in hits]
        assert scores == sorted(scores, reverse=True)

    def test_k_is_respected(self, index):
        assert len(index.search("TLS cipher", k=2)) <= 2


class TestQueryConstruction:

    def test_includes_the_signals_that_match(self, finding_factory):
        q = research.build_query(finding_factory(
            cve_id="CVE-2021-44228", name="Apache Log4j RCE",
            port="8080", nvd_description="JNDI lookup flaw"))
        assert "CVE-2021-44228" in q
        assert "Apache Log4j RCE" in q
        assert "port 8080" in q
        assert "JNDI" in q

    def test_omits_meaningless_port_zero(self, finding_factory):
        assert "port 0" not in research.build_query(finding_factory(port="0"))

    def test_works_without_a_cve(self, finding_factory):
        q = research.build_query(finding_factory(cve_id=None, name="Self-Signed Certificate"))
        assert "Self-Signed Certificate" in q


class TestGrounding:

    def test_grounded_result_cites_sources(self, index, finding_factory):
        result = research.research_finding(finding_factory(
            cve_id="CVE-2021-44228", name="Apache Log4j Remote Code Execution",
            nvd_description="JNDI lookup remote code execution"), index)

        assert result["grounded"] is True
        assert result["sources"]
        assert result["sources"][0]["file"] == "log4j.md"

    def test_unrelated_finding_is_marked_ungrounded(self, index, finding_factory):
        """
        Honesty check. If nothing in the KB matches, the agent must say so rather
        than attach the nearest irrelevant passage.
        """
        result = research.research_finding(finding_factory(
            cve_id="CVE-9999-0001",
            name="Quantum flux capacitor misalignment in warp core",
            nvd_description="Dilithium crystal resonance exceeds tolerance",
            scanner_solution="", port="0"), index)

        assert result["grounded"] is False
        assert result["sources"] == []

    def test_falls_back_to_scanner_text_when_nothing_matches(self, index, finding_factory):
        result = research.research_finding(finding_factory(
            cve_id="CVE-9999-0002",
            name="Quantum flux capacitor misalignment in warp core",
            nvd_description="Dilithium crystal resonance exceeds tolerance",
            scanner_solution="Realign the flux capacitor", port="0"), index)

        assert result["grounded"] is False
        assert "Realign the flux capacitor" in result["summary"]

    def test_summary_includes_retrieved_text(self, index, finding_factory):
        result = research.research_finding(finding_factory(
            cve_id="CVE-2017-0144", name="Windows SMBv1 MS17-010", port="445"), index)
        assert "Retrieved guidance" in result["summary"]
        assert "smb.md" in result["summary"]

    def test_relative_cutoff_drops_weak_tail_matches(self, index, finding_factory):
        """A hit far below the best one is a different topic, not a weaker answer."""
        result = research.research_finding(finding_factory(
            cve_id="CVE-2017-0144", name="Windows SMBv1 MS17-010 SMB signing",
            port="445"), index)

        if len(result["sources"]) > 1:
            best = result["sources"][0]["score"]
            assert all(s["score"] >= best * research.RELATIVE_CUTOFF
                       for s in result["sources"])


class TestBatchResearch:

    def test_only_processes_target_priorities(self, finding_factory):
        high = finding_factory(cve_id="CVE-2021-44228", name="Log4j RCE")
        high.priority = "high"
        low = finding_factory(cve_id="CVE-1999-0524", name="ICMP Timestamp")
        low.priority = "low"

        research.research_all([high, low], prefer_semantic=False)

        assert high.remediation_summary is not None
        assert low.remediation_summary is None, "low findings get no ticket, so skip the work"
