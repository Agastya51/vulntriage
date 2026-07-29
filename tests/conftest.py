"""
Shared fixtures.

Nothing in the test suite touches the network. Enrichment is the only agent
that would, and tests either stub it or set the fields it would have set.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models import Finding  # noqa: E402


@pytest.fixture
def nessus_csv(tmp_path):
    """A small Nessus export covering the cases the parser has to handle."""
    csv = tmp_path / "scan.csv"
    csv.write_text(
        "CVE,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also\n"
        # normal row
        "CVE-2021-44228,Critical,10.0.0.1,tcp,8080,Log4Shell,syn,desc,Upgrade Log4j,\n"
        # two CVEs in one cell -> must split into two findings
        '"CVE-2017-0144, CVE-2017-0145",Critical,10.0.0.2,tcp,445,MS17-010,syn,desc,Patch,\n'
        # no CVE -> still kept, misconfigurations matter
        ",Medium,10.0.0.3,tcp,443,Self-Signed Certificate,syn,desc,Get a real cert,\n"
        # informational -> must be dropped
        ",None,10.0.0.1,tcp,0,Nessus Scan Information,syn,desc,n/a,\n"
        ",None,10.0.0.2,udp,0,Traceroute Information,syn,desc,n/a,\n"
        # exact duplicate of row 1 -> must be de-duplicated
        "CVE-2021-44228,Critical,10.0.0.1,tcp,8080,Log4Shell,syn,desc,Upgrade Log4j,\n"
        # lowercase CVE -> must be normalised to uppercase
        "cve-2014-0160,High,10.0.0.4,tcp,443,Heartbleed,syn,desc,Upgrade OpenSSL,\n",
        encoding="utf-8",
    )
    return csv


@pytest.fixture
def nmap_xml(tmp_path):
    """Minimal Nmap XML with one open port and one closed one."""
    xml = tmp_path / "scan.xml"
    xml.write_text(
        '<?xml version="1.0"?>\n'
        '<nmaprun>\n'
        '  <host>\n'
        '    <address addr="192.168.1.10" addrtype="ipv4"/>\n'
        '    <ports>\n'
        '      <port protocol="tcp" portid="22">\n'
        '        <state state="open"/>\n'
        '        <service name="ssh" product="OpenSSH" version="8.2p1"/>\n'
        '      </port>\n'
        '      <port protocol="tcp" portid="23">\n'
        '        <state state="closed"/>\n'
        '        <service name="telnet"/>\n'
        '      </port>\n'
        '    </ports>\n'
        '  </host>\n'
        '</nmaprun>\n',
        encoding="utf-8",
    )
    return xml


def make_finding(**kw) -> Finding:
    """Finding with sensible defaults; override whatever the test cares about."""
    defaults = dict(
        host="10.0.0.1", port="443", name="Test finding",
        raw_severity="Medium", cve_id="CVE-2021-44228",
    )
    defaults.update(kw)
    return Finding(**defaults)


@pytest.fixture
def finding_factory():
    return make_finding
