"""
Sample scan generator
---------------------
Writes a Nessus-format CSV so you can run the whole pipeline without having
Nessus or a lab VM set up yet.

The CVEs below are real, long-since-patched, well-documented vulnerabilities --
the same ones used as teaching examples in every security course. Using real
IDs matters here: it means NVD, EPSS and CISA KEV all return genuine data, so
you're demoing an actual working enrichment path rather than a mock.

The hosts are RFC 5737 / RFC 1918 addresses reserved for documentation and
private use. They are not routable and belong to nobody.

    python generate_sample_data.py
"""

import csv
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "data" / "sample_scan.csv"

# (CVE, plugin name, scanner risk, port, protocol, description, solution)
CATALOG = [
    ("CVE-2021-44228", "Apache Log4j Remote Code Execution (Log4Shell)", "Critical", "8080", "tcp",
     "The remote host runs a version of Apache Log4j affected by a remote code execution flaw via JNDI lookup in logged strings.",
     "Upgrade Apache Log4j to 2.17.1 or later."),

    ("CVE-2017-0144", "Microsoft Windows SMBv1 Remote Code Execution (MS17-010)", "Critical", "445", "tcp",
     "The remote Windows host is missing security update MS17-010 and is affected by a flaw in the SMBv1 server.",
     "Apply MS17-010 and disable SMBv1."),

    ("CVE-2019-0708", "Microsoft Windows Remote Desktop Services RCE (BlueKeep)", "Critical", "3389", "tcp",
     "The remote host is affected by a pre-authentication remote code execution flaw in Remote Desktop Services.",
     "Apply the vendor patch for CVE-2019-0708 and enable Network Level Authentication."),

    ("CVE-2020-1472", "Netlogon Elevation of Privilege (Zerologon)", "Critical", "135", "tcp",
     "The remote domain controller is affected by an elevation of privilege flaw in the Netlogon Remote Protocol.",
     "Apply the August 2020 or later cumulative update and enforce secure RPC."),

    ("CVE-2014-0160", "OpenSSL Information Disclosure (Heartbleed)", "High", "443", "tcp",
     "The remote service is affected by an information disclosure flaw in the OpenSSL TLS heartbeat extension.",
     "Upgrade OpenSSL to 1.0.1g or later and reissue affected certificates."),

    ("CVE-2022-22965", "Spring Framework Remote Code Execution (Spring4Shell)", "Critical", "8080", "tcp",
     "The remote web application uses a version of Spring Framework affected by a data-binding remote code execution flaw.",
     "Upgrade Spring Framework to 5.3.18 / 5.2.20 or later."),

    ("CVE-2021-26855", "Microsoft Exchange Server SSRF (ProxyLogon)", "Critical", "443", "tcp",
     "The remote Exchange server is affected by a server-side request forgery flaw allowing authentication bypass.",
     "Apply the March 2021 Exchange cumulative update."),

    ("CVE-2016-2183", "SSL/TLS Medium Strength Cipher Suites Supported (SWEET32)", "Medium", "443", "tcp",
     "The remote host supports the use of 64-bit block ciphers such as 3DES which are vulnerable to birthday attacks.",
     "Reconfigure the affected application to disable 3DES and other 64-bit block ciphers."),

    ("CVE-2014-3566", "SSLv3 Padding Oracle Downgrade (POODLE)", "Medium", "443", "tcp",
     "The remote host is affected by a man-in-the-middle information disclosure flaw in SSL 3.0.",
     "Disable SSLv3 entirely and use TLS 1.2 or later."),

    ("CVE-2023-48795", "SSH Prefix Truncation Weakness (Terrapin)", "Medium", "22", "tcp",
     "The remote SSH server is affected by a prefix truncation weakness in the BPP extension negotiation.",
     "Upgrade OpenSSH to 9.6 or later, or disable the affected ChaCha20-Poly1305 and CBC-EtM modes."),

    ("CVE-2018-15473", "OpenSSH Username Enumeration", "Medium", "22", "tcp",
     "The version of OpenSSH on the remote host allows an attacker to determine whether a username is valid.",
     "Upgrade OpenSSH to 7.8 or later."),

    ("CVE-2016-2115", "SMB Signing Not Required", "Medium", "445", "tcp",
     "Signing is not required on the remote SMB server, allowing man-in-the-middle attacks.",
     "Enforce SMB message signing in the host configuration."),

    ("CVE-1999-0517", "SNMP Agent Default Community Name (public)", "High", "161", "udp",
     "The community string of the remote SNMP server can be guessed as 'public'.",
     "Disable SNMP if unused, or change the default community string and filter UDP 161."),

    ("CVE-2011-3389", "TLS CBC Plaintext Recovery (BEAST)", "Low", "443", "tcp",
     "The remote service supports TLS 1.0 with CBC ciphers which may allow plaintext recovery.",
     "Disable TLS 1.0 and prefer TLS 1.2 or later with AEAD cipher suites."),

    ("CVE-1999-0524", "ICMP Timestamp Request Remote Date Disclosure", "Low", "0", "icmp",
     "The remote host answers ICMP timestamp requests, revealing the system clock.",
     "Filter outgoing ICMP timestamp replies at the firewall."),

    ("", "SSL Self-Signed Certificate", "Medium", "8443", "tcp",
     "The X.509 certificate chain for this service is not signed by a recognised certificate authority.",
     "Install a certificate issued by a trusted certificate authority."),

    ("", "Web Server Directory Listing Enabled", "Medium", "80", "tcp",
     "The remote web server discloses the contents of directories that have no index file.",
     "Disable directory indexing in the web server configuration."),

    ("", "Unsupported Operating System Detected", "Critical", "0", "tcp",
     "The remote operating system is no longer supported and receives no security updates.",
     "Upgrade to a currently supported operating system release."),
]

# RFC 1918 private + RFC 5737 documentation ranges. Not routable, owned by no one.
HOSTS = [
    "192.168.56.101",   # typical VirtualBox host-only lab address
    "192.168.56.102",
    "10.10.10.15",
    "10.10.10.22",
    "192.0.2.40",       # RFC 5737 TEST-NET-1
]

INFO_ROWS = [
    ("", "Nessus Scan Information", "None", "0", "tcp",
     "This plugin displays information about the Nessus scan itself.", "n/a"),
    ("", "Traceroute Information", "None", "0", "udp",
     "It was possible to obtain traceroute information.", "n/a"),
    ("", "OS Identification", "None", "0", "tcp",
     "It is possible to guess the remote operating system.", "n/a"),
    ("", "Common Platform Enumeration (CPE)", "None", "0", "tcp",
     "It was possible to enumerate CPE names matching the remote system.", "n/a"),
]


def generate(seed: int = 7) -> Path:
    random.seed(seed)   # same output every run, so demos are reproducible
    OUT.parent.mkdir(parents=True, exist_ok=True)

    rows = []

    # Real findings -- each vuln lands on 1-3 hosts, as it would in a real scan
    for cve, name, risk, port, proto, desc, soln in CATALOG:
        for host in random.sample(HOSTS, k=random.randint(1, 3)):
            rows.append({
                "CVE": cve,
                "Risk": risk,
                "Host": host,
                "Protocol": proto,
                "Port": port,
                "Name": name,
                "Synopsis": desc[:90],
                "Description": desc,
                "Solution": soln,
                "See Also": "",
            })

    # Informational noise -- the pipeline should filter all of this out
    for host in HOSTS:
        for cve, name, risk, port, proto, desc, soln in INFO_ROWS:
            rows.append({
                "CVE": cve, "Risk": risk, "Host": host, "Protocol": proto,
                "Port": port, "Name": name, "Synopsis": desc[:90],
                "Description": desc, "Solution": soln, "See Also": "",
            })

    random.shuffle(rows)

    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=[
            "CVE", "Risk", "Host", "Protocol", "Port",
            "Name", "Synopsis", "Description", "Solution", "See Also",
        ])
        writer.writeheader()
        writer.writerows(rows)

    real = sum(1 for r in rows if r["Risk"] != "None")
    print(f"Wrote {OUT}")
    print(f"  {len(rows)} rows total  ({real} real findings, {len(rows) - real} informational)")
    print(f"  {len({r['Host'] for r in rows})} hosts")
    print(f"  {len({r['CVE'] for r in rows if r['CVE']})} unique CVEs")
    return OUT


if __name__ == "__main__":
    generate()
