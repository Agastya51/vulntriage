"""
Presentation layer
------------------
Design tokens, injected CSS, and the rank-shift ladder.

Direction: a clinical instrument panel, not a SOC terminal. "Triage" is a term
borrowed from emergency medicine -- sorting casualties by who needs attention
first, using colour-coded tags. That is literally what this tool does, and it is
a more honest visual register than the black-and-acid-green hacker aesthetic:
this thing outputs tickets a human has to sign off, so it should read as
measured rather than theatrical.

Consequence: the interface is quiet everywhere except the triage scale itself,
which is the only saturated colour in the product.
"""

# Bump this whenever the stylesheet or layout changes. It's printed in the
# sidebar so "am I actually running the new build?" is answerable at a glance.
BUILD = "2026.07.29-5"


# ---------------------------------------------------------------- design tokens

BONE = "#F5F6F4"        # page surface — cool paper, not cream
CARD = "#FFFFFF"
INK = "#131A21"         # primary text
GRAPHITE = "#5C6672"    # secondary text
RULE = "#DCE0E3"        # hairlines

# The triage scale. The only saturated colour in the interface.
IMMEDIATE = "#A62B1F"   # critical
URGENT = "#BE6410"      # high
DELAYED = "#8A7212"     # medium
MINOR = "#2F6486"       # low

TRIAGE = {
    "critical": IMMEDIATE,
    "high": URGENT,
    "medium": DELAYED,
    "low": MINOR,
}

DISPLAY = "'IBM Plex Sans Condensed', 'Arial Narrow', sans-serif"
BODY = "'IBM Plex Sans', system-ui, sans-serif"
DATA = "'IBM Plex Mono', ui-monospace, monospace"


# ------------------------------------------------------------------------- CSS

def html(markup: str) -> str:
    """
    Public wrapper around _compact, for inline HTML written in app.py.

    Anything passed to st.markdown(..., unsafe_allow_html=True) should go
    through this. See _compact for why.
    """
    return _compact(markup)


def _compact(html: str) -> str:
    """
    Collapse an HTML string onto contiguous lines.

    Streamlit renders markdown, and markdown treats a blank line as the end of a
    raw HTML block. Leave one in the middle of a <style> tag and everything after
    it gets rendered as literal text on the page. Every component in this module
    goes through here.
    """
    return "\n".join(line for line in html.splitlines() if line.strip())


def stylesheet() -> str:
    return _compact(f"""
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans+Condensed:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500;600&display=swap');
  :root {{
    --bone: {BONE}; --card: {CARD}; --ink: {INK};
    --graphite: {GRAPHITE}; --rule: {RULE};
    --immediate: {IMMEDIATE}; --urgent: {URGENT};
    --delayed: {DELAYED}; --minor: {MINOR};
  }}

  .stApp {{ background: var(--bone); }}

  /* Typeface is set on the root and inherited. Two rules here, both learned the
     hard way:
     1. Never target Streamlit's generated classes ([class*="st-"]) — that also
        matches icon spans.
     2. Never set font-family on a *container* class like .stFileUploader either,
        because the icon span lives inside it and inherits.
     Streamlit draws icons as font ligatures: it writes the literal text
     "upload" into a span and the icon font turns it into a glyph. Any other
     face on that span and the ligature fails, printing the raw word. */
  html, body {{ font-family: {BODY}; }}
  .stMarkdown, .stMarkdown p, .stMarkdown li, .stMarkdown td, .stMarkdown th,
  input, textarea {{
    font-family: {BODY};
  }}
  body, .stMarkdown p, .stMarkdown li, .stMarkdown td {{ color: var(--ink); }}
  /* Belt and braces: restore the icon face wherever Streamlit draws a glyph. */
  [data-testid="stIconMaterial"], span[translate="no"],
  .material-symbols-rounded, .material-icons, [class*="material-symbols"] {{
    font-family: "Material Symbols Rounded", "Material Icons" !important;
    font-feature-settings: "liga" !important;
    font-variation-settings: normal !important;
    letter-spacing: normal !important;
    text-transform: none !important;
    font-style: normal !important;
  }}

  /* Headings take the condensed face — instrument-panel labelling */
  h1, h2, h3, h4 {{
    font-family: {DISPLAY};
    letter-spacing: -0.005em;
    color: var(--ink);
  }}

  h1 {{ font-weight: 700; font-size: 2.1rem; }}
  h2 {{ font-weight: 600; font-size: 1.35rem; }}
  h3 {{ font-weight: 600; font-size: 1.05rem; }}

  /* Masthead */
  .vt-masthead {{
    border-bottom: 2px solid var(--ink);
    padding-bottom: 0.85rem;
    margin-bottom: 1.6rem;
  }}
  .vt-eyebrow {{
    font-family: {DISPLAY};
    font-weight: 600;
    font-size: 0.68rem;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--graphite);
    margin-bottom: 0.3rem;
  }}
  .vt-title {{
    font-family: {DISPLAY};
    font-weight: 700;
    font-size: 2.3rem;
    line-height: 1;
    margin: 0 0 0.35rem 0;
  }}
  .vt-standfirst {{
    font-size: 0.94rem;
    color: var(--graphite);
    max-width: 62ch;
    line-height: 1.5;
  }}

  /* Vitals strip — the run's headline numbers */
  .vt-vitals {{
    display: flex; flex-wrap: wrap; gap: 0;
    border: 1px solid var(--rule);
    background: var(--card);
    margin-bottom: 1.4rem;
  }}
  .vt-vital {{
    flex: 1 1 0; min-width: 108px;
    padding: 0.75rem 1rem;
    border-right: 1px solid var(--rule);
  }}
  .vt-vital:last-child {{ border-right: none; }}
  .vt-vital-label {{
    font-family: {DISPLAY};
    font-size: 0.63rem; font-weight: 600;
    letter-spacing: 0.13em; text-transform: uppercase;
    color: var(--graphite);
  }}
  .vt-vital-value {{
    font-family: {DATA};
    font-size: 1.6rem; font-weight: 500;
    line-height: 1.15; margin-top: 0.15rem;
  }}
  .vt-vital-value.flag {{ color: var(--immediate); }}

  /* Triage tag */
  .vt-tag {{
    display: inline-block;
    font-family: {DISPLAY};
    font-size: 0.64rem; font-weight: 700;
    letter-spacing: 0.1em; text-transform: uppercase;
    color: #fff; padding: 0.12rem 0.5rem;
    vertical-align: 0.08em;
  }}
  .vt-tag.critical {{ background: var(--immediate); }}
  .vt-tag.high     {{ background: var(--urgent); }}
  .vt-tag.medium   {{ background: var(--delayed); }}
  .vt-tag.low      {{ background: var(--minor); }}

  /* Thesis callout above the ladder */
  .vt-thesis {{
    border-left: 3px solid var(--ink);
    padding: 0.15rem 0 0.15rem 0.95rem;
    margin: 0.4rem 0 1.4rem 0;
    font-size: 1.02rem; line-height: 1.5;
    max-width: 68ch;
  }}
  .vt-thesis strong {{ font-weight: 600; }}

  /* Data-ish text */
  .vt-mono {{ font-family: {DATA}; font-size: 0.85rem; }}

  code, .stCode, pre {{ font-family: {DATA} !important; }}

  /* Tabs — flatten Streamlit's pill styling into ruled labels */
  .stTabs [data-baseweb="tab-list"] {{
    gap: 1.7rem; border-bottom: 1px solid var(--rule);
  }}
  .stTabs [data-baseweb="tab"] {{
    font-family: {DISPLAY}; font-weight: 600;
    font-size: 0.78rem; letter-spacing: 0.09em;
    text-transform: uppercase; color: var(--graphite);
    background: transparent; padding: 0.55rem 0;
  }}
  .stTabs [aria-selected="true"] {{ color: var(--ink); }}

  /* Buttons — squared, deliberate */
  .stButton > button {{
    font-family: {DISPLAY}; font-weight: 600;
    letter-spacing: 0.05em; text-transform: uppercase;
    font-size: 0.78rem; border-radius: 2px;
    border: 1px solid var(--ink);
  }}
  .stButton > button[kind="primary"] {{
    background: var(--ink); border-color: var(--ink);
  }}

  section[data-testid="stSidebar"] {{
    background: var(--card);
    border-right: 1px solid var(--rule);
  }}

  .stDataFrame {{ border: 1px solid var(--rule); }}

  /* Feed cards — landing state */
  .vt-feeds {{ display:flex; flex-wrap:wrap; gap:0;
    border:1px solid var(--rule); background:var(--card); margin:1.5rem 0; }}
  .vt-feed {{ flex:1 1 220px; padding:1.1rem 1.2rem;
    border-right:1px solid var(--rule); }}
  .vt-feed:last-child {{ border-right:none; }}
  .vt-feed-name {{ font-family:{DATA}; font-size:0.72rem; font-weight:600;
    letter-spacing:0.1em; color:var(--graphite); }}
  .vt-feed-q {{ font-family:{DISPLAY}; font-weight:600; font-size:1.02rem;
    margin:0.35rem 0 0.4rem 0; line-height:1.25; }}
  .vt-feed-body {{ font-size:0.83rem; line-height:1.55; color:var(--graphite); }}

  /* Ticket metric strip */
  .vt-ticket-head {{ display:flex; flex-wrap:wrap; gap:0;
    border:1px solid var(--rule); background:var(--bone); margin-bottom:0.9rem; }}
  .vt-metric {{ flex:1 1 0; min-width:96px; padding:0.55rem 0.85rem;
    border-right:1px solid var(--rule); }}
  .vt-metric:last-child {{ border-right:none; }}
  .vt-metric span {{ display:block; font-family:{DISPLAY}; font-size:0.6rem;
    font-weight:600; letter-spacing:0.12em; text-transform:uppercase;
    color:var(--graphite); }}
  .vt-metric b {{ font-family:{DATA}; font-size:1.12rem; font-weight:500; }}
  .vt-metric b.flag {{ color:var(--immediate); }}

  /* Empty states point somewhere */
  .vt-empty {{ border:1px dashed var(--rule); background:var(--card);
    padding:2rem 1.6rem; text-align:center; }}
  .vt-empty-title {{ font-family:{DISPLAY}; font-weight:600; font-size:1.05rem;
    margin-bottom:0.35rem; }}
  .vt-empty-body {{ font-size:0.87rem; color:var(--graphite);
    max-width:46ch; margin:0 auto; line-height:1.55; }}

  /* Queue counter */
  .vt-counter {{ font-family:{DATA}; font-size:0.85rem; color:var(--graphite); }}
  .vt-counter b {{ color:var(--ink); font-weight:600; }}

  @media (prefers-reduced-motion: reduce) {{
    * {{ animation: none !important; transition: none !important; }}
  }}
</style>
""")


# ------------------------------------------------------------------ components

def masthead() -> str:
    return _compact(f"""
<div class="vt-masthead">
  <div class="vt-eyebrow">Vulnerability triage console</div>
  <div class="vt-title">VulnTriage</div>
  <div class="vt-standfirst">
    Scanners rank by how bad a vulnerability would be if exploited. This ranks by
    whether anyone is exploiting it — cross-referencing NVD, EPSS and CISA KEV,
    then stopping for a human before any ticket is drafted.
  </div>
</div>
""")


def vitals(summary: dict) -> str:
    kev = summary.get("in_kev", 0)
    cells = [
        ("Findings", summary.get("total", 0), False),
        ("Unique CVEs", summary.get("unique_cves", 0), False),
        ("Hosts", summary.get("hosts", 0), False),
        ("Immediate", summary.get("critical", 0), False),
        ("Exploited now", kev, kev > 0),
    ]
    html = "".join(
        f'<div class="vt-vital">'
        f'<div class="vt-vital-label">{label}</div>'
        f'<div class="vt-vital-value{" flag" if flag else ""}">{value}</div>'
        f'</div>'
        for label, value, flag in cells
    )
    return f'<div class="vt-vitals">{html}</div>'


def tag(priority: str) -> str:
    p = priority.lower()
    return f'<span class="vt-tag {p}">{p}</span>'


# ------------------------------------------------ signature: rank-shift ladder

def rank_ladder(comparison: dict, limit: int = 12) -> str:
    """
    Two complete ranked lists, side by side, with the same findings connected.

    Left: the top N as a scanner would order them (CVSS descending).
    Right: the top N once exploit likelihood and confirmed exploitation count.

    A curve sloping up to the right is something severity alone buried. Findings
    that enter the right-hand list from below the left-hand window arrive as a
    dashed stub, labelled with where they actually sat.

    The rank numbers are the content, not decoration — position changing is the
    entire argument the tool is making.
    """
    right_rows = comparison.get("top_rows", [])[:limit]
    left_rows = comparison.get("top_baseline_rows", [])[:limit]
    if not right_rows:
        return "<p>Nothing to compare.</p>"

    ROW_H = 32
    PAD_TOP = 58
    PAD_BOT = 26
    LEFT_LABEL_X = 0
    LEFT_EDGE = 300        # where left rows end / curves depart
    RIGHT_EDGE = 470       # where curves arrive / right rows begin
    WIDTH = 960
    height = PAD_TOP + max(len(left_rows), len(right_rows)) * ROW_H + PAD_BOT

    left_slot = {id(r["finding"]): i for i, r in enumerate(left_rows)}

    def y_of(i):
        return PAD_TOP + i * ROW_H

    p = [
        f'<svg viewBox="0 0 {WIDTH} {height}" width="100%" '
        f'style="max-width:{WIDTH}px" role="img" '
        f'aria-label="The same findings ranked by severity alone and by composite risk">'
    ]

    # --- column headers ---
    p.append(
        f'<text x="{LEFT_LABEL_X}" y="22" font-family={DISPLAY!r} font-size="11" '
        f'font-weight="600" letter-spacing="1.7" fill="{GRAPHITE}">'
        f'AS THE SCANNER ORDERS IT</text>'
        f'<text x="{LEFT_LABEL_X}" y="38" font-family={BODY!r} font-size="10.5" '
        f'fill="{GRAPHITE}">CVSS severity only</text>'
        f'<line x1="{LEFT_LABEL_X}" y1="46" x2="{LEFT_EDGE}" y2="46" '
        f'stroke="{RULE}" stroke-width="1"/>'

        f'<text x="{RIGHT_EDGE}" y="22" font-family={DISPLAY!r} font-size="11" '
        f'font-weight="600" letter-spacing="1.7" fill="{INK}">'
        f'AS EXPLOIT DATA ORDERS IT</text>'
        f'<text x="{RIGHT_EDGE}" y="38" font-family={BODY!r} font-size="10.5" '
        f'fill="{GRAPHITE}">severity + likelihood + confirmed exploitation</text>'
        f'<line x1="{RIGHT_EDGE}" y1="46" x2="{WIDTH}" y2="46" '
        f'stroke="{INK}" stroke-width="1.5"/>'
    )

    # --- left column ---
    for i, r in enumerate(left_rows):
        y = y_of(i)
        p.append(
            f'<text x="{LEFT_LABEL_X}" y="{y}" font-family={DATA!r} font-size="11" '
            f'fill="{GRAPHITE}">{i + 1}</text>'
            f'<text x="{LEFT_LABEL_X + 26}" y="{y}" font-family={DATA!r} '
            f'font-size="11.5" fill="{GRAPHITE}">{_esc(r["label"])[:24]}</text>'
        )
        if r["cvss"] is not None:
            p.append(
                f'<text x="{LEFT_EDGE - 8}" y="{y}" font-family={DATA!r} font-size="11" '
                f'fill="{GRAPHITE}" text-anchor="end">{r["cvss"]:.1f}</text>'
            )

    # --- connectors ---
    mid = (LEFT_EDGE + RIGHT_EDGE) / 2
    for j, r in enumerate(right_rows):
        y_to = y_of(j) - 4
        i = left_slot.get(id(r["finding"]))

        if i is None:
            # Arrives from below the visible left-hand window. Spread the entry
            # points along the bottom edge in true rank order, so five findings
            # that were buried at #18 and #31 don't collapse onto one point.
            total = max(len(comparison["rows"]), 1)
            depth = min(r["baseline_rank"] / total, 1.0)
            x_from = LEFT_EDGE + 6 - (LEFT_EDGE - 40) * (1 - depth) * 0.55
            y_from = height - PAD_BOT + 6
            dash, opacity = ' stroke-dasharray="2 3"', 0.75
        else:
            x_from = LEFT_EDGE + 6
            y_from = y_of(i) - 4
            dash, opacity = "", 0.85

        moved_up = r["delta"] > 0
        colour = TRIAGE.get(r["priority"], GRAPHITE) if moved_up else RULE
        stroke_w = 2.2 if moved_up and r["delta"] > 3 else (1.4 if moved_up else 1)

        p.append(
            f'<path d="M {x_from} {y_from} C {mid} {y_from}, '
            f'{mid} {y_to}, {RIGHT_EDGE - 6} {y_to}" fill="none" '
            f'stroke="{colour}" stroke-width="{stroke_w}" opacity="{opacity}"{dash}/>'
        )

    # --- right column ---
    for j, r in enumerate(right_rows):
        y = y_of(j)
        colour = TRIAGE.get(r["priority"], GRAPHITE)

        p.append(
            f'<rect x="{RIGHT_EDGE}" y="{y - 11}" width="3.5" height="14" fill="{colour}"/>'
            f'<text x="{RIGHT_EDGE + 12}" y="{y}" font-family={DATA!r} font-size="11" '
            f'fill="{INK}">{j + 1}</text>'
            f'<text x="{RIGHT_EDGE + 38}" y="{y}" font-family={DATA!r} font-size="11.5" '
            f'fill="{INK}">{_esc(r["label"])[:24]}</text>'
        )

        if r["in_kev"]:
            p.append(
                f'<text x="{RIGHT_EDGE + 232}" y="{y}" font-family={DISPLAY!r} '
                f'font-size="9.5" font-weight="700" letter-spacing="1" '
                f'fill="{IMMEDIATE}">EXPLOITED NOW</text>'
            )

        if r["epss"] is not None:
            p.append(
                f'<text x="{RIGHT_EDGE + 348}" y="{y}" font-family={DATA!r} '
                f'font-size="10" fill="{GRAPHITE}" text-anchor="end">'
                f'{r["epss"] * 100:.1f}%</text>'
            )

        if r["delta"] != 0:
            up = r["delta"] > 0
            p.append(
                f'<text x="{WIDTH}" y="{y}" font-family={DATA!r} font-size="11" '
                f'fill="{colour if up else GRAPHITE}" text-anchor="end">'
                f'{"↑" if up else "↓"}{abs(r["delta"])}</text>'
            )

    p.append("</svg>")
    return "".join(p)


def _esc(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def ladder_legend() -> str:
    return (
        f'<div style="font-family:{BODY};font-size:0.78rem;color:{GRAPHITE};'
        f'margin-top:0.5rem;line-height:1.6">'
        f'A coloured curve sloping up to the right is a finding that severity '
        f'alone buried. Grey curves moved down or held. Dashed lines start below '
        f'the visible rows. Left-hand numbers are CVSS.'
        f'</div>'
    )


# ------------------------------------------------------------- landing state

def feed_cards() -> str:
    """
    What the three feeds each answer. Shown on the landing state, because the
    combination is the whole idea and it's worth stating before anyone runs
    anything.
    """
    feeds = [
        ("NVD", "How bad would this be?",
         "The official CVSS base score. Impact if someone exploits it."),
        ("EPSS", "Will anyone actually exploit it?",
         "FIRST.org's daily estimate of exploitation probability over the next "
         "thirty days."),
        ("CISA KEV", "Is someone exploiting it right now?",
         "The US government's catalogue of vulnerabilities confirmed to be under "
         "active attack."),
    ]
    cells = "".join(
        f'<div class="vt-feed">'
        f'<div class="vt-feed-name">{name}</div>'
        f'<div class="vt-feed-q">{question}</div>'
        f'<div class="vt-feed-body">{body}</div>'
        f'</div>'
        for name, question, body in feeds
    )
    return f'<div class="vt-feeds">{cells}</div>'


# ----------------------------------------------------------- ticket rendering

def ticket_header(t: dict) -> str:
    """The numbers that drive the decision, above the prose."""
    cvss = f'{t["cvss"]:.1f}' if t.get("cvss") is not None else "—"
    epss = f'{t["epss"] * 100:.1f}%' if t.get("epss") is not None else "—"
    kev = "Yes" if t.get("in_kev") else "No"
    kev_class = ' class="flag"' if t.get("in_kev") else ""

    return _compact(f"""
<div class="vt-ticket-head">
  <div class="vt-metric"><span>Composite</span><b>{t["score"]}</b></div>
  <div class="vt-metric"><span>CVSS</span><b>{cvss}</b></div>
  <div class="vt-metric"><span>Exploit likelihood</span><b>{epss}</b></div>
  <div class="vt-metric"><span>Exploited now</span><b{kev_class}>{kev}</b></div>
</div>
""")


def empty_state(title: str, body: str) -> str:
    """An empty screen should point somewhere, not just report emptiness."""
    return (
        f'<div class="vt-empty">'
        f'<div class="vt-empty-title">{title}</div>'
        f'<div class="vt-empty-body">{body}</div>'
        f'</div>'
    )


def run_narrative(summary: dict, comparison_stats: dict) -> str:
    """
    A sentence about what just happened. Digits alone don't tell you whether
    the run was interesting.
    """
    total = summary.get("total", 0)
    hosts = summary.get("hosts", 0)
    kev = summary.get("in_kev", 0)
    displaced = comparison_stats.get("top10_displaced", 0)

    parts = [f"{total} findings across {hosts} hosts."]

    if kev:
        parts.append(
            f"<strong>{kev}</strong> of them are being exploited in the wild "
            f"right now."
        )

    if displaced:
        parts.append(
            f"Ordering by real risk instead of severity changes "
            f"<strong>{displaced} of the top 10</strong>."
        )
    else:
        parts.append("Severity and exploit data agree on the top of the queue here.")

    return " ".join(parts)
