"""
The shape of a single vulnerability finding as it moves through the pipeline.

A Finding starts life "raw" (just what the scanner told us) and gets fields
filled in as it passes through each agent:

    ingestion  -> cve_id, host, port, name, raw_severity
    enrichment -> cvss_score, epss_probability, in_kev, description
    scoring    -> priority_score, priority
    research   -> remediation_summary, research_sources
    reporting  -> ticket_text
"""

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    # --- set by the ingestion agent ---
    host: str
    port: str
    name: str                       # plugin / vulnerability title
    raw_severity: str = "Info"      # what the scanner said (Critical/High/...)
    cve_id: Optional[str] = None
    scanner_description: str = ""
    scanner_solution: str = ""

    # --- set by the enrichment agent ---
    cvss_score: Optional[float] = None      # 0.0 - 10.0   (from NVD)
    cvss_vector: Optional[str] = None
    epss_probability: Optional[float] = None  # 0.0 - 1.0  (from FIRST.org)
    epss_percentile: Optional[float] = None
    in_kev: bool = False                    # actively exploited? (from CISA)
    kev_date_added: Optional[str] = None
    nvd_description: str = ""
    enrichment_notes: list = field(default_factory=list)

    # --- set by the scoring agent ---
    priority_score: float = 0.0     # 0 - 100 composite
    priority: str = "low"           # critical / high / medium / low

    # --- set by the research agent ---
    remediation_summary: Optional[str] = None
    research_sources: list = field(default_factory=list)   # which KB docs it came from
    research_grounded: bool = False                        # False = nothing matched

    # --- set by the reporting agent ---
    ticket_text: Optional[str] = None

    # --- set by the human approval gate ---
    approved: Optional[bool] = None
    reviewer_note: str = ""

    def to_dict(self):
        return asdict(self)

    @property
    def label(self) -> str:
        """Short human-readable identifier used in the UI."""
        cve = self.cve_id or "no-CVE"
        return f"{cve} @ {self.host}:{self.port}"
