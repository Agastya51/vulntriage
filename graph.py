"""
The pipeline, wired as a LangGraph state machine.

    ingest -> enrich -> score -> research -> report -> [APPROVAL GATE] -> finalize

Everything up to the gate runs on its own. At the gate the graph calls
`interrupt()`, which suspends execution and hands control back to whoever
invoked it (our Streamlit app). The graph's state is saved by the checkpointer
at that exact point. When a human sends a decision back via `Command(resume=…)`,
the graph picks up from that same node -- it does not re-run ingest/enrich/score.

That last property is the whole reason to use a graph here rather than a plain
function: enrichment makes dozens of rate-limited network calls, and you do not
want those repeating every time a reviewer clicks a button.
"""

from typing import TypedDict, Optional

from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt, Command
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from agents import ingestion, enrichment, scoring, reporting, research

# Live progress hook. The UI registers a callback here before invoking the
# graph; enrichment calls it as it works through the CVE list. It lives at
# module level rather than in the graph state because a function can't be
# serialised into a checkpoint.
_PROGRESS_HOOK = None


def set_progress_hook(fn):
    """Register a callable(fraction: float, message: str) — or None to clear."""
    global _PROGRESS_HOOK
    _PROGRESS_HOOK = fn

# The checkpointer refuses to deserialise arbitrary classes unless you say so
# explicitly -- a sensible default, since a checkpoint is untrusted input.
# We only carry our own Finding dataclass, so we allow exactly that one.
SERIALIZER = JsonPlusSerializer(allowed_msgpack_modules=[("models", "Finding")])


class TriageState(TypedDict, total=False):
    """
    Everything the pipeline carries between nodes.

    Findings are kept as Finding objects (not dicts) because every agent
    already reads and writes their attributes directly.
    """
    scan_paths: list
    findings: list
    table_rows: list           # list of dicts -- NOT a DataFrame, see note below
    summary: dict
    ticket_queue: list         # findings that cleared the ticket threshold
    approved: list             # reviewer said yes
    rejected: list             # reviewer said no
    stage: str                 # for the UI progress display
    force_refresh: bool
    rebuild_index: bool
    prefer_semantic: bool

# Note on table_rows: the checkpointer serialises the whole state with msgpack
# so it can freeze at the interrupt. A pandas DataFrame isn't msgpack
# serialisable, so the graph carries plain dicts and the UI turns them into a
# DataFrame at the last moment. Keep anything you put in state simple.


# --------------------------------------------------------------------- nodes

def _tick(fraction: float, message: str):
    if _PROGRESS_HOOK:
        _PROGRESS_HOOK(fraction, message)


def ingest_node(state: TriageState) -> dict:
    _tick(0.0, "Reading scan files")
    findings = ingestion.ingest(state["scan_paths"])
    return {"findings": findings, "stage": f"Ingested {len(findings)} findings"}


def enrich_node(state: TriageState) -> dict:
    # Enrichment reports 0..1 across its own work. It's the long pole in the
    # run, so give it most of the bar: 0.05 through 0.88.
    def scaled(fraction, message):
        _tick(0.05 + fraction * 0.83, message)

    findings = enrichment.enrich(
        state["findings"],
        progress_callback=scaled if _PROGRESS_HOOK else None,
        force_refresh=state.get("force_refresh", False),
    )
    n_kev = sum(1 for f in findings if f.in_kev)
    return {"findings": findings, "stage": f"Enriched — {n_kev} in CISA KEV"}


def score_node(state: TriageState) -> dict:
    _tick(0.90, "Ranking by composite risk")
    findings = scoring.score_all(state["findings"])
    return {"findings": findings, "stage": "Scored and ranked"}


def research_node(state: TriageState) -> dict:
    """
    Retrieval-grounded remediation text for the findings that will get tickets.

    Runs before reporting because reporting's ticket template embeds
    remediation_summary -- so this has to have filled it in first.
    """
    _tick(0.94, "Retrieving remediation guidance")
    findings = research.research_all(
        state["findings"],
        rebuild=state.get("rebuild_index", False),
        prefer_semantic=state.get("prefer_semantic", True),
    )
    n = sum(1 for f in findings if f.research_grounded)
    return {"findings": findings, "stage": f"Researched — {n} grounded in KB"}


def report_node(state: TriageState) -> dict:
    _tick(0.99, "Drafting tickets")
    findings = state["findings"]
    queue = reporting.prepare_tickets(findings)
    return {
        "table_rows": reporting.build_report_rows(findings),
        "summary": reporting.summary_counts(findings),
        "ticket_queue": queue,
        "stage": f"{len(queue)} tickets drafted, awaiting review",
    }


def approval_node(state: TriageState) -> dict:
    """
    The one place a human has to act.

    interrupt() throws control back to the caller with the payload below. The
    graph stays parked here until someone resumes it with a decision dict of
    the form {ticket_label: True/False}.
    """
    queue = state.get("ticket_queue", [])

    if not queue:
        return {"approved": [], "rejected": [], "stage": "Nothing needed review"}

    decisions = interrupt({
        "type": "approval_required",
        "count": len(queue),
        "tickets": [
            {
                "label": f.label,
                "name": f.name,
                "priority": f.priority,
                "score": f.priority_score,
                "cvss": f.cvss_score,
                "epss": f.epss_probability,
                "in_kev": f.in_kev,
                "detail": (f.nvd_description or f.scanner_description or "").strip(),
                "remediation": f.remediation_summary,
                "sources": getattr(f, "research_sources", []),
                "text": f.ticket_text,
            }
            for f in queue
        ],
    })

    # --- resumes here once a human replies ---
    decisions = decisions or {}
    approved, rejected = [], []

    for f in queue:
        ok = decisions.get(f.label, False)
        f.approved = bool(ok)
        (approved if ok else rejected).append(f)

    return {
        "approved": approved,
        "rejected": rejected,
        "stage": f"{len(approved)} approved, {len(rejected)} rejected",
    }


def finalize_node(state: TriageState) -> dict:
    """
    Where a real deployment would call the Jira / ServiceNow API for each
    approved ticket. Left as a no-op on purpose -- this project stops at the
    approved draft.
    """
    approved = state.get("approved", [])
    return {"stage": f"Complete — {len(approved)} ticket(s) cleared for filing"}


# --------------------------------------------------------------------- build

def build_graph():
    g = StateGraph(TriageState)

    g.add_node("ingest", ingest_node)
    g.add_node("enrich", enrich_node)
    g.add_node("score", score_node)
    g.add_node("research", research_node)
    g.add_node("report", report_node)
    g.add_node("approval", approval_node)
    g.add_node("finalize", finalize_node)

    g.add_edge(START, "ingest")
    g.add_edge("ingest", "enrich")
    g.add_edge("enrich", "score")
    g.add_edge("score", "research")
    g.add_edge("research", "report")
    g.add_edge("report", "approval")
    g.add_edge("approval", "finalize")
    g.add_edge("finalize", END)

    # A checkpointer is REQUIRED for interrupt() to work -- it's what lets the
    # graph freeze its state at the gate and thaw it again later.
    return g.compile(checkpointer=MemorySaver(serde=SERIALIZER))


# ------------------------------------------------------------------- helpers

def run_until_approval(graph, scan_paths: list, thread_id: str, force_refresh: bool = False,
                       rebuild_index: bool = False, prefer_semantic: bool = True):
    """
    Kick off a run. Returns (result, interrupt_payload).
    interrupt_payload is None if the graph finished without needing a human.
    """
    config = {"configurable": {"thread_id": thread_id}}
    result = graph.invoke(
        {
            "scan_paths": scan_paths,
            "force_refresh": force_refresh,
            "rebuild_index": rebuild_index,
            "prefer_semantic": prefer_semantic,
        },
        config=config,
    )

    if "__interrupt__" in result:
        return result, result["__interrupt__"][0].value

    return result, None


def resume_with_decisions(graph, decisions: dict, thread_id: str):
    """Send the reviewer's yes/no map back in and let the graph finish."""
    config = {"configurable": {"thread_id": thread_id}}
    return graph.invoke(Command(resume=decisions), config=config)
