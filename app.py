"""
VulnTriage console
------------------
    streamlit run app.py

Streamlit re-runs this file top to bottom on every interaction, so anything that
must survive a click lives in st.session_state -- including the compiled graph
and its thread_id, which is what lets the approval gate resume the same run
rather than starting a fresh one.

Visual direction and tokens live in ui.py.
"""

import tempfile
import uuid
from pathlib import Path

import streamlit as st

import graph as G
import ui
from agents import comparison, ingestion, reporting, research, scoring, timing

st.set_page_config(
    page_title="VulnTriage",
    page_icon="◧",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(ui.stylesheet(), unsafe_allow_html=True)


# --------------------------------------------------------------- session state

for key, default in {
    "graph": None, "thread_id": None, "phase": "idle",
    "interrupt_payload": None, "final_state": None, "run_state": None,
    "decisions": {},
}.items():
    st.session_state.setdefault(key, default)


def reset_run():
    st.session_state.update({
        "graph": None, "thread_id": None, "phase": "idle",
        "interrupt_payload": None, "final_state": None, "run_state": None,
        "decisions": {},
    })


def save_uploads(files) -> list:
    """Streamlit hands us in-memory files; the parsers want paths on disk."""
    tmpdir = Path(tempfile.mkdtemp(prefix="vulntriage_"))
    paths = []
    for f in files:
        p = tmpdir / f.name.replace(" ", "_")
        p.write_bytes(f.getbuffer())
        paths.append(str(p))
    return paths


st.markdown(ui.masthead(), unsafe_allow_html=True)


# --------------------------------------------------------------------- sidebar

with st.sidebar:
    st.markdown('<div class="vt-eyebrow" style="margin-bottom:0.6rem">'
                'New triage run</div>', unsafe_allow_html=True)

    uploaded = st.file_uploader(
        "Scan files",
        type=["csv", "xml"],
        accept_multiple_files=True,
        help="Nessus CSV export or Nmap XML. Several files are merged and de-duplicated.",
    )

    use_sample = st.checkbox(
        "Use bundled sample scan",
        value=not uploaded,
        help="15 real, long-patched CVEs across 5 lab hosts.",
    )

    with st.expander("Options"):
        force_refresh = st.checkbox(
            "Re-query the feeds", value=False,
            help="Ignores the cache. Slower, but picks up today's EPSS scores.")
        rebuild_index = st.checkbox(
            "Rebuild the knowledge base index", value=False,
            help="Do this after editing anything in data/remediation_kb/.")

    # Tell people what they're in for before they commit to waiting.
    pending_paths = None
    if uploaded:
        pending_paths = save_uploads(uploaded)
    elif use_sample:
        sample = Path(__file__).parent / "data" / "sample_scan.csv"
        if sample.exists():
            pending_paths = [str(sample)]

    if pending_paths and st.session_state.phase == "idle":
        try:
            preview = ingestion.ingest(pending_paths)
            est = timing.estimate(preview)
            if est["uncached"]:
                note = (f"{len(preview)} findings · {est['uncached']} new CVEs "
                        f"to look up · {est['phrase']}")
            else:
                note = f"{len(preview)} findings · all cached · a few seconds"
            st.caption(note)
        except Exception:
            pass

    run_clicked = st.button("Run triage", type="primary", use_container_width=True)

    if st.session_state.phase != "idle":
        if st.button("Start over", use_container_width=True):
            reset_run()
            st.rerun()

    st.divider()

    try:
        backend = research.backend_name()
    except Exception:
        backend = "unavailable"

    st.markdown(
        ui.html(f'''<div style="font-size:0.78rem;line-height:1.75;color:{ui.GRAPHITE}">
        <div class="vt-eyebrow">Feeds</div>
        NVD · FIRST.org EPSS · CISA KEV<br><br>
        <div class="vt-eyebrow">Retrieval</div>
        <span class="vt-mono">{backend}</span><br><br>
        All three feeds are free and need no key. NVD rate-limits anonymous
        callers, so CVEs we haven't seen before take about seven seconds each.
        Everything is cached, so a second run on the same scan is instant.
        <br><br>
        <span style="font-size:0.72rem">build {ui.BUILD}</span>
        </div>'''),
        unsafe_allow_html=True,
    )


# ------------------------------------------------------------------- execution

if run_clicked:
    if not pending_paths:
        st.error("Pick a scan file on the left, or tick the sample scan.")
        st.stop()

    st.session_state.graph = G.build_graph()
    st.session_state.thread_id = str(uuid.uuid4())

    est = timing.estimate(ingestion.ingest(pending_paths))

    bar = st.progress(0.0)
    line = st.empty()
    if est["uncached"]:
        line.caption(
            f"Looking up {est['uncached']} CVEs we haven't seen before — "
            f"{est['phrase']}. {est['cached']} already cached."
        )
    else:
        line.caption("Everything is cached. This will be quick.")

    def on_progress(fraction, message):
        bar.progress(min(max(fraction, 0.0), 1.0))
        line.caption(message)

    G.set_progress_hook(on_progress)
    try:
        result, payload = G.run_until_approval(
            st.session_state.graph, pending_paths, st.session_state.thread_id,
            force_refresh=force_refresh, rebuild_index=rebuild_index,
        )
    except Exception as exc:
        bar.empty()
        line.empty()
        st.error(
            f"The run stopped: {type(exc).__name__} — {exc}\n\n"
            "If this was a network timeout, the feeds are occasionally slow; "
            "running again will reuse whatever was already cached."
        )
        st.stop()
    finally:
        G.set_progress_hook(None)

    bar.empty()
    line.empty()

    st.session_state.run_state = result
    if payload:
        st.session_state.interrupt_payload = payload
        st.session_state.decisions = {
            t["label"]: t["in_kev"] for t in payload["tickets"]
        }
        st.session_state.phase = "awaiting_approval"
    else:
        st.session_state.final_state = result
        st.session_state.phase = "done"

    st.rerun()


# --------------------------------------------------------------- landing state

state = st.session_state.final_state or st.session_state.run_state

if not state:
    st.markdown(
        ui.html('''<div class="vt-thesis">
        A scan of a modest network comes back with hundreds of findings. Sorting
        them by the scanner's severity rating answers one question —
        <strong>how bad would this be if someone exploited it</strong> — and
        stays silent on the one that decides your week: is anyone actually
        exploiting it? Most published vulnerabilities never are.
        </div>'''),
        unsafe_allow_html=True,
    )

    st.markdown(ui.feed_cards(), unsafe_allow_html=True)

    st.markdown(
        ui.html(f'''<div style="font-size:0.9rem;line-height:1.6;color:{ui.GRAPHITE};
        max-width:70ch">
        Put those three together and the queue reorders. On the bundled sample
        scan, five of the top ten change places. Pick a scan on the left to see
        it happen — the sample works if you don't have one to hand.
        </div>'''),
        unsafe_allow_html=True,
    )

    with st.expander("What happens when you press run"):
        st.markdown("""
**Ingestion** parses Nessus CSV or Nmap XML into normalised findings, drops
informational rows, splits multi-CVE cells, and de-duplicates across files.

**Enrichment** asks the three feeds above about every CVE. This is the slow part
— NVD rate-limits anonymous callers, so a CVE we've never looked up takes about
seven seconds. Results are cached, so you pay that cost once.

**Scoring** combines the three signals into one 0–100 composite.

**Research** retrieves remediation guidance from a FAISS index over vendor
documents. Nothing is generated: passages appear verbatim with their source file
and relevance score, so every line in a ticket traces back to something you
control.

**Reporting** drafts a ticket for anything in the top two bands.

**The approval gate** calls LangGraph's `interrupt()`. The graph stops and its
state is checkpointed at that exact point. It resumes only when you submit your
decisions — and resuming doesn't re-run the slow enrichment.
        """)
    st.stop()


# --------------------------------------------------------------------- results

summary = state.get("summary", {})
findings = state.get("findings", [])
cmp = comparison.compare_rankings(findings)

st.markdown(ui.vitals(summary), unsafe_allow_html=True)
st.markdown(
    f'<div class="vt-thesis">{ui.run_narrative(summary, cmp["stats"])}</div>',
    unsafe_allow_html=True,
)

tab_shift, tab_all, tab_review, tab_detail = st.tabs(
    ["The reordering", "All findings", "Approval gate", "One finding"]
)


# --------------------------------------------------- tab: the signature view

with tab_shift:
    st.markdown(
        f'<div style="font-size:0.95rem;line-height:1.55;max-width:72ch;'
        f'margin-bottom:1rem">{comparison.headline(cmp)}</div>',
        unsafe_allow_html=True,
    )

    st.markdown(ui.rank_ladder(cmp), unsafe_allow_html=True)
    st.markdown(ui.ladder_legend(), unsafe_allow_html=True)

    st.write("")
    left, right = st.columns(2)

    with left:
        st.markdown('<div class="vt-eyebrow">Severity buried these</div>',
                    unsafe_allow_html=True)
        if cmp["promoted"]:
            for r in cmp["promoted"][:6]:
                why = []
                if r["in_kev"]:
                    why.append("exploited in the wild")
                if r["epss"] is not None and r["epss"] > 0.1:
                    why.append(f"{r['epss'] * 100:.0f}% exploit likelihood")
                st.markdown(
                    f'<div style="margin-bottom:0.55rem;font-size:0.87rem">'
                    f'{ui.tag(r["priority"])} '
                    f'<span class="vt-mono">{r["label"]}</span> '
                    f'<span style="color:{ui.GRAPHITE}">#{r["baseline_rank"]} → '
                    f'#{r["composite_rank"]} · '
                    f'{", ".join(why) or "higher exploit likelihood"}</span></div>',
                    unsafe_allow_html=True)
        else:
            st.caption("Nothing moved up meaningfully in this scan.")

    with right:
        st.markdown('<div class="vt-eyebrow">Severity overstated these</div>',
                    unsafe_allow_html=True)
        if cmp["demoted"]:
            for r in cmp["demoted"][:6]:
                epss = (f"{r['epss'] * 100:.2f}% exploit likelihood"
                        if r["epss"] is not None else "no exploit data")
                st.markdown(
                    f'<div style="margin-bottom:0.55rem;font-size:0.87rem">'
                    f'{ui.tag(r["priority"])} '
                    f'<span class="vt-mono">{r["label"]}</span> '
                    f'<span style="color:{ui.GRAPHITE}">#{r["baseline_rank"]} → '
                    f'#{r["composite_rank"]} · {epss}</span></div>',
                    unsafe_allow_html=True)
        else:
            st.caption("Nothing moved down meaningfully in this scan.")

    st.write("")
    st.caption(
        f"{cmp['stats']['moved']} of {cmp['stats']['total']} findings sit in a "
        f"different position under the two orderings.")


# ------------------------------------------------------------- tab: full table

with tab_all:
    rows = state.get("table_rows", [])
    if rows:
        df = reporting.build_report_table(rows)
        st.dataframe(
            df, use_container_width=True, hide_index=True, height=520,
            column_config={
                "Score": st.column_config.ProgressColumn(
                    "Composite", min_value=0, max_value=100, format="%.1f"),
                "CVSS": st.column_config.NumberColumn("CVSS", format="%.1f"),
                "EPSS %": st.column_config.NumberColumn(
                    "EPSS", format="%.2f%%",
                    help="Probability of exploitation in the next 30 days"),
            },
        )
        st.download_button(
            "Download as CSV", df.to_csv(index=False).encode(),
            file_name="vulntriage_report.csv", mime="text/csv")
    else:
        st.markdown(ui.empty_state(
            "No findings in this scan",
            "Every row was informational. That's a good result, but there's "
            "nothing here to triage."), unsafe_allow_html=True)


# --------------------------------------------------------------- tab: the gate

with tab_review:
    if st.session_state.phase == "awaiting_approval":
        payload = st.session_state.interrupt_payload
        tickets = payload["tickets"]
        decisions = st.session_state.decisions

        approved_now = sum(1 for v in decisions.values() if v)

        st.markdown(
            f'<div class="vt-thesis">The graph is paused at '
            f'<span class="vt-mono">interrupt()</span>. Nothing is filed until '
            f'you submit, and rejecting a draft simply raises no ticket — the '
            f'finding stays in the report either way.<br><br>'
            f'<span class="vt-counter"><b>{approved_now}</b> of '
            f'<b>{len(tickets)}</b> marked for filing.</span></div>',
            unsafe_allow_html=True,
        )

        b1, b2, b3, _ = st.columns([1, 1, 1, 2])
        if b1.button("Select exploited", use_container_width=True,
                     help="Tick only the findings on the CISA KEV list"):
            st.session_state.decisions = {t["label"]: t["in_kev"] for t in tickets}
            st.rerun()
        if b2.button("Select all", use_container_width=True):
            st.session_state.decisions = {t["label"]: True for t in tickets}
            st.rerun()
        if b3.button("Clear all", use_container_width=True):
            st.session_state.decisions = {t["label"]: False for t in tickets}
            st.rerun()

        st.write("")

        for t in tickets:
            picked = decisions.get(t["label"], False)
            mark = "●" if picked else "○"
            flag = " · exploited now" if t["in_kev"] else ""

            with st.expander(f"{mark}  {t['label']} — {t['score']}{flag}",
                             expanded=t["in_kev"]):
                st.markdown(ui.tag(t["priority"]), unsafe_allow_html=True)
                st.markdown(ui.ticket_header(t), unsafe_allow_html=True)

                st.markdown(f"**{t['name']}**")
                if t.get("detail"):
                    st.markdown(
                        f'<div style="font-size:0.87rem;line-height:1.6;'
                        f'max-width:80ch;color:{ui.GRAPHITE}">{t["detail"]}</div>',
                        unsafe_allow_html=True)

                st.write("")
                st.markdown('<div class="vt-eyebrow">Remediation</div>',
                            unsafe_allow_html=True)
                if t.get("sources"):
                    cites = " · ".join(
                        f'<span class="vt-mono">{s["file"]}</span> ({s["score"]})'
                        for s in t["sources"])
                    st.markdown(
                        f'<div style="font-size:0.78rem;color:{ui.GRAPHITE};'
                        f'margin-bottom:0.5rem">Retrieved from {cites}</div>',
                        unsafe_allow_html=True)
                st.markdown(t.get("remediation") or "_No guidance available._")

                with st.popover("Raw ticket text"):
                    st.code(t["text"], language=None)

                new_val = st.checkbox(
                    "File this one", value=picked, key=f"ok_{t['label']}")
                if new_val != picked:
                    st.session_state.decisions[t["label"]] = new_val
                    st.rerun()

        st.write("")
        if st.button(f"Submit — file {approved_now} ticket(s)",
                     type="primary", use_container_width=True):
            st.session_state.final_state = G.resume_with_decisions(
                st.session_state.graph, st.session_state.decisions,
                st.session_state.thread_id)
            st.session_state.phase = "done"
            st.rerun()

    elif st.session_state.phase == "done":
        final = st.session_state.final_state
        approved = final.get("approved", [])
        rejected = final.get("rejected", [])

        st.markdown(
            f'<div class="vt-thesis"><strong>{len(approved)} cleared for '
            f'filing, {len(rejected)} left alone.</strong><br>A production '
            f'deployment would POST the approved drafts to Jira or ServiceNow '
            f'from here. This project stops at the approved draft on purpose.'
            f'</div>', unsafe_allow_html=True)

        for f in approved:
            with st.expander(f"{f.label} — {f.priority_score}"):
                st.code(f.ticket_text, language=None)

        if rejected:
            st.markdown('<div class="vt-eyebrow">No ticket raised</div>',
                        unsafe_allow_html=True)
            for f in rejected:
                st.markdown(
                    f'<div style="font-size:0.85rem;color:{ui.GRAPHITE}">'
                    f'<span class="vt-mono">{f.label}</span> · '
                    f'{f.priority_score}</div>', unsafe_allow_html=True)
    else:
        st.markdown(ui.empty_state(
            "Nothing waiting for review",
            "Nothing in this scan reached the threshold where a ticket gets "
            "drafted. Findings below High are still in the report."),
            unsafe_allow_html=True)


# ------------------------------------------------------------ tab: one finding

with tab_detail:
    if not findings:
        st.markdown(ui.empty_state("Nothing to inspect yet",
                                   "Run a scan and this fills in."),
                    unsafe_allow_html=True)
    else:
        labels = [f"{f.priority.upper()} · {f.label} · {f.name[:46]}"
                  for f in findings]
        pick = st.selectbox("Finding", range(len(labels)),
                            format_func=lambda i: labels[i],
                            label_visibility="collapsed")
        f = findings[pick]

        col_a, col_b = st.columns([3, 2])

        with col_a:
            st.markdown('<div class="vt-eyebrow">How the score was reached</div>',
                        unsafe_allow_html=True)
            st.code(scoring.explain_score(f), language=None)

        with col_b:
            st.markdown('<div class="vt-eyebrow">What the feeds returned</div>',
                        unsafe_allow_html=True)
            st.markdown(
                f'<div style="font-size:0.87rem;line-height:1.9">'
                f'<span class="vt-mono">{f.cve_id or "no CVE"}</span><br>'
                f'<span class="vt-mono">{f.host}:{f.port}</span><br>'
                f'Scanner said <strong>{f.raw_severity}</strong></div>',
                unsafe_allow_html=True)
            if f.cvss_vector:
                st.caption(f"CVSS vector · {f.cvss_vector}")
            if f.epss_percentile is not None:
                st.caption(f"More likely to be exploited than "
                           f"{f.epss_percentile * 100:.0f}% of all published CVEs")
            if f.in_kev:
                st.error(f"On the CISA KEV list since "
                         f"{f.kev_date_added or 'an unrecorded date'}")
            for note in f.enrichment_notes:
                st.caption(note)

        if f.nvd_description:
            st.markdown('<div class="vt-eyebrow">NVD description</div>',
                        unsafe_allow_html=True)
            st.markdown(
                f'<div style="font-size:0.88rem;line-height:1.6;max-width:80ch">'
                f'{f.nvd_description}</div>', unsafe_allow_html=True)

        if f.remediation_summary:
            st.write("")
            st.markdown('<div class="vt-eyebrow">Remediation</div>',
                        unsafe_allow_html=True)
            if f.research_grounded and f.research_sources:
                cites = " · ".join(
                    f'<span class="vt-mono">{s["file"]}</span> ({s["score"]})'
                    for s in f.research_sources)
                st.markdown(
                    f'<div style="font-size:0.8rem;color:{ui.GRAPHITE};'
                    f'margin-bottom:0.5rem">Retrieved from {cites}</div>',
                    unsafe_allow_html=True)
            else:
                st.caption("No knowledge-base match. Showing the scanner's own "
                           "solution text.")
            st.markdown(f.remediation_summary)
