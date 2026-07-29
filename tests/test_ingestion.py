"""Ingestion agent — parsing, filtering, splitting, de-duplication."""

import pytest

from agents import ingestion


class TestNessusCSV:

    def test_drops_informational_rows(self, nessus_csv):
        findings = ingestion.ingest(nessus_csv)
        names = [f.name for f in findings]
        assert "Nessus Scan Information" not in names
        assert "Traceroute Information" not in names

    def test_splits_multiple_cves_in_one_cell(self, nessus_csv):
        findings = ingestion.ingest(nessus_csv)
        ms17 = [f for f in findings if f.name == "MS17-010"]
        assert len(ms17) == 2
        assert {f.cve_id for f in ms17} == {"CVE-2017-0144", "CVE-2017-0145"}

    def test_keeps_findings_without_a_cve(self, nessus_csv):
        """Misconfigurations have no CVE but still need remediating."""
        findings = ingestion.ingest(nessus_csv)
        no_cve = [f for f in findings if f.cve_id is None]
        assert len(no_cve) == 1
        assert no_cve[0].name == "Self-Signed Certificate"

    def test_deduplicates_identical_rows(self, nessus_csv):
        findings = ingestion.ingest(nessus_csv)
        log4j = [f for f in findings if f.cve_id == "CVE-2021-44228"]
        assert len(log4j) == 1, "the duplicate row should have been collapsed"

    def test_normalises_cve_case(self, nessus_csv):
        findings = ingestion.ingest(nessus_csv)
        assert any(f.cve_id == "CVE-2014-0160" for f in findings)
        assert not any(f.cve_id and f.cve_id.islower() for f in findings)

    def test_preserves_scanner_fields(self, nessus_csv):
        findings = ingestion.ingest(nessus_csv)
        log4j = next(f for f in findings if f.cve_id == "CVE-2021-44228")
        assert log4j.host == "10.0.0.1"
        assert log4j.port == "8080"
        assert log4j.raw_severity == "Critical"
        assert log4j.scanner_solution == "Upgrade Log4j"

    def test_expected_total(self, nessus_csv):
        # 1 log4j (deduped) + 2 ms17 + 1 self-signed + 1 heartbleed
        assert len(ingestion.ingest(nessus_csv)) == 5


class TestNmapXML:

    def test_only_open_ports(self, nmap_xml):
        findings = ingestion.ingest(nmap_xml)
        assert len(findings) == 1
        assert findings[0].port == "22"

    def test_captures_service_banner(self, nmap_xml):
        f = ingestion.ingest(nmap_xml)[0]
        assert "ssh" in f.name.lower()
        assert "OpenSSH" in f.scanner_description


class TestMultipleFiles:

    def test_merges_and_dedupes_across_files(self, nessus_csv, nmap_xml):
        merged = ingestion.ingest([nessus_csv, nmap_xml])
        assert len(merged) == 6      # 5 from CSV + 1 from XML
        assert {"10.0.0.1", "192.168.1.10"} <= {f.host for f in merged}

    def test_rejects_unknown_extension(self, tmp_path):
        bad = tmp_path / "scan.txt"
        bad.write_text("nope")
        with pytest.raises(ValueError, match="Unsupported"):
            ingestion.ingest(bad)


class TestCVEPattern:

    @pytest.mark.parametrize("text,expected", [
        ("CVE-2021-44228", ["CVE-2021-44228"]),
        ("cve-2021-44228", ["CVE-2021-44228"]),
        ("CVE-2021-44228, CVE-2021-45046", ["CVE-2021-44228", "CVE-2021-45046"]),
        ("CVE-2021-1234567", ["CVE-2021-1234567"]),   # 7-digit IDs are valid
        ("", []),
        ("no identifiers here", []),
    ])
    def test_extraction(self, text, expected):
        assert ingestion._split_cves(text) == expected
