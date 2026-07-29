"""
Ingestion agent
---------------
Takes whatever the scanner gave us (Nessus CSV today, Nmap XML too) and turns
it into a clean list of Finding objects. Nothing clever happens here on
purpose -- this agent's only job is "make the messy input uniform".

Two rules it follows:
  1. Drop rows the scanner marked as purely informational (Risk = None).
  2. One row per (CVE, host, port). Nessus sometimes lists several CVEs in a
     single cell separated by commas, so we split those into separate findings.
"""

import csv
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from models import Finding

# Nessus writes these as the Risk column. Anything else we treat as info.
REAL_SEVERITIES = {"critical", "high", "medium", "low"}

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _split_cves(cell: str) -> list:
    """'CVE-2021-1234, CVE-2021-5678' -> ['CVE-2021-1234', 'CVE-2021-5678']"""
    if not cell:
        return []
    return [m.upper() for m in CVE_PATTERN.findall(cell)]


def parse_nessus_csv(path) -> list:
    """Read a Nessus CSV export into Finding objects."""
    findings = []

    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.DictReader(fh)

        for row in reader:
            severity = (row.get("Risk") or "").strip()
            if severity.lower() not in REAL_SEVERITIES:
                continue  # skip informational rows

            host = (row.get("Host") or "").strip()
            port = (row.get("Port") or "0").strip()
            name = (row.get("Name") or "Unnamed finding").strip()
            desc = (row.get("Description") or "").strip()
            soln = (row.get("Solution") or "").strip()

            cves = _split_cves(row.get("CVE") or "")

            if cves:
                for cve in cves:
                    findings.append(Finding(
                        host=host, port=port, name=name,
                        raw_severity=severity, cve_id=cve,
                        scanner_description=desc, scanner_solution=soln,
                    ))
            else:
                # Still worth keeping -- misconfigurations often have no CVE
                findings.append(Finding(
                    host=host, port=port, name=name,
                    raw_severity=severity, cve_id=None,
                    scanner_description=desc, scanner_solution=soln,
                ))

    return findings


def parse_nmap_xml(path) -> list:
    """
    Read an Nmap XML file (nmap -sV -oX out.xml ...).

    Plain Nmap doesn't report CVEs unless you ran a script like `--script vuln`,
    so most findings here will have cve_id=None and get scored on severity
    alone. That's expected and fine.
    """
    findings = []
    tree = ET.parse(path)
    root = tree.getroot()

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        host = addr_el.get("addr") if addr_el is not None else "unknown"

        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port = port_el.get("portid", "0")
            svc_el = port_el.find("service")
            svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""

            banner = " ".join(x for x in (product, version) if x)
            title = f"Open port: {svc_name}" + (f" ({banner})" if banner else "")

            # Look for CVEs in any script output attached to this port
            found_cves = []
            for script_el in port_el.findall("script"):
                found_cves.extend(_split_cves(script_el.get("output", "")))

            if found_cves:
                for cve in set(found_cves):
                    findings.append(Finding(
                        host=host, port=port, name=title,
                        raw_severity="Medium", cve_id=cve,
                        scanner_description=f"Service {svc_name} {banner}".strip(),
                    ))
            else:
                findings.append(Finding(
                    host=host, port=port, name=title,
                    raw_severity="Low", cve_id=None,
                    scanner_description=f"Service {svc_name} {banner}".strip(),
                ))

    return findings


def ingest(paths) -> list:
    """
    Main entry point. Give it one path or a list of paths; it figures out the
    format from the extension and returns a de-duplicated list of Findings.
    """
    if isinstance(paths, (str, Path)):
        paths = [paths]

    all_findings = []
    for p in paths:
        p = Path(p)
        suffix = p.suffix.lower()
        if suffix == ".csv":
            all_findings.extend(parse_nessus_csv(p))
        elif suffix == ".xml":
            all_findings.extend(parse_nmap_xml(p))
        else:
            raise ValueError(f"Unsupported scan file type: {p.name} (need .csv or .xml)")

    # De-duplicate on (cve, host, port, name) -- the same issue often appears
    # in more than one scan file when you scan overlapping ranges.
    seen, unique = set(), []
    for f in all_findings:
        key = (f.cve_id, f.host, f.port, f.name)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique
