# VulnTriage

![Python](https://img.shields.io/badge/python-3.10+-blue)
![Tests](https://img.shields.io/badge/tests-144%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

An agentic vulnerability-triage copilot. It takes raw scanner output, works out
which findings actually matter by cross-referencing three live public feeds, and
drafts remediation tickets — but stops and waits for a human before anything is
filed.

<!-- Replace this with a screenshot of the "The reordering" tab.
     Save it as docs/screenshot.png and uncomment:
![VulnTriage](docs/screenshot.png)
-->

---

## The problem it solves

A Nessus scan of a modest network returns hundreds of findings. Sorting them by
the scanner's own severity rating is a poor guide to what to fix first, because
severity only answers *"how bad would this be if someone exploited it"*. It says
nothing about whether anyone is actually exploiting it.

Most published CVEs are never exploited at all. So a queue sorted by CVSS sends
you chasing scary-looking bugs nobody uses, while a boring-looking one is being
actively abused. VulnTriage fixes the sort order.

---

## What it actually changes

The console opens on the comparison, because that is the whole argument. The
same findings are ranked twice — once as a scanner orders them, once with
exploit data included — and the connecting lines show what moved.

On the bundled sample scan, **5 of the top 10 change**. The largest single move
is a finding sitting at #26 by severity that lands at #3 once you account for it
being on CISA's actively-exploited list.

That gap is the work you would otherwise have done in the wrong order.

---

## How it works

```
ingest → enrich → score → research → report → [HUMAN APPROVAL] → finalize
```

| Stage | What it does |
|---|---|
| **Ingestion** | Parses Nessus CSV / Nmap XML into normalised findings. Drops informational rows, splits multi-CVE cells, de-duplicates. |
| **Enrichment** | For every CVE, queries three free public feeds (below). |
| **Scoring** | Combines them into one 0–100 composite score. |
| **Research** | Retrieves remediation guidance from a FAISS index over vendor docs, so fix text is grounded in real documents rather than model memory. |
| **Reporting** | Drafts a copy-pasteable ticket for anything in the top two bands. |
| **Approval gate** | Calls LangGraph's `interrupt()` — the graph stops dead until a human decides. |

### The three feeds

| Feed | Question it answers | Cost |
|---|---|---|
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) | How bad is it? (CVSS base score) | Free, no key |
| [FIRST.org EPSS](https://www.first.org/epss/api) | How likely is it to be exploited in the next 30 days? | Free, no key |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Is it being exploited **right now**? | Free, public domain |

Combining exploit-likelihood with severity is standard practice in commercial
vulnerability management, not a metric invented for this project.

### The composite score

```
score = 50 × (CVSS / 10)        impact if exploited
      + 35 × √(EPSS)            predicted likelihood
      + 15 × (1 if in KEV)      confirmed active exploitation
```

The square root on EPSS is deliberate: EPSS is heavily skewed, with most CVEs
under 0.05. Using it raw would flatten the whole term to near-zero and waste the
signal. Weights live in one dict in `agents/scoring.py` so they're easy to
defend and adjust.

---

## Setup

**Requires:** Python 3.10+. Nothing else — no Nessus install needed, a sample
scan is bundled.

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open <http://localhost:8501>.

If `streamlit` isn't found on PATH, use `python -m streamlit run app.py`.

Prefer the terminal?

```bash
python run_cli.py              # sample scan, interactive approval
python run_cli.py --auto       # sample scan, approve everything
python run_cli.py myscan.csv   # your own file
```

### First run is slow — that's expected

NVD rate-limits anonymous callers to about 5 requests per 30 seconds, so the
first pass over unseen CVEs takes roughly 7 seconds each. Everything is cached
to `cache/` afterwards, so re-runs are instant.

---

## Deploying

The app runs on [Streamlit Community Cloud](https://share.streamlit.io) for free.

**Before you deploy, build the seed cache:**

```bash
python build_seed_cache.py
```

This queries the feeds once for the sample scan's CVEs and writes the answers to
`data/seed_cache/`, which is committed. Without it a hosted instance starts cold
and the first visitor waits out a two-minute NVD crawl before seeing anything.

Then:

1. Push to a **public** GitHub repository — Streamlit's free tier requires one
2. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub
3. **New app** → pick the repo → main file is `app.py`
4. Deploy

Nothing else to configure: no secrets, no API keys, no environment variables.
All three feeds are anonymous.

**One thing to know about the free tier.** It gives you roughly 1 GB of memory,
which is why `sentence-transformers` stays commented out in `requirements.txt` —
PyTorch alone would exceed it. The TF-IDF backend is what runs in production, and
on a corpus this size it routes every sample finding to the right document
anyway.

---

## Using your own scans

**Nessus** — export results as CSV. The parser expects these columns:
`CVE, Risk, Host, Protocol, Port, Name, Synopsis, Description, Solution, See Also`

**Nmap** — `nmap -sV -oX output.xml <target>`. Plain Nmap doesn't report CVEs,
so add `--script vuln` if you want CVE matches to come through.

> **Only scan hosts you own or have written permission to test.** For practice,
> run a deliberately vulnerable VM locally — Metasploitable or DVWA both exist
> for exactly this purpose. Scanning anything else is likely illegal.

---

## Why a graph instead of a plain function

The approval gate is the reason. LangGraph's `interrupt()` suspends execution
mid-node and the checkpointer freezes state at that exact point. When a human
submits their decisions, the graph resumes *from that node* — it does not re-run
ingestion or enrichment.

That matters because enrichment makes dozens of rate-limited network calls. In a
plain request/response app, every click of "approve" would re-trigger all of
them. Here the expensive work happens once.

---

## Layout

```
vulntriage/
├── app.py                    Streamlit console
├── run_cli.py                terminal runner
├── graph.py                  LangGraph state machine + approval gate
├── models.py                 the Finding dataclass
├── ui.py                     design tokens, CSS, the rank-shift ladder
├── generate_sample_data.py   makes data/sample_scan.csv
├── build_seed_cache.py       pre-warms the feed cache before deploying
├── agents/
│   ├── ingestion.py          Nessus CSV + Nmap XML parsers
│   ├── enrichment.py         NVD / EPSS / CISA KEV clients
│   ├── scoring.py            composite score + plain-English explanation
│   ├── research.py           FAISS index + retrieval
│   ├── comparison.py         ranks twice and diffs
│   ├── timing.py             how long will this run take
│   └── reporting.py          table builder + ticket drafter
├── tests/                    144 tests, none touch the network
├── data/
│   ├── sample_scan.csv       bundled demo scan
│   ├── seed_cache/           committed feed answers, so a deploy starts warm
│   └── remediation_kb/       the corpus the research agent searches
└── cache/                    feed responses + FAISS index (safe to delete)
```

---

## What's deliberately not here

**Nothing files a real ticket.** `finalize_node` in `graph.py` is where a Jira
or ServiceNow call would go. It's a no-op on purpose — the project stops at an
approved draft.

**No text is generated.** The research agent retrieves passages and shows them
verbatim with a citation. There is no LLM in the loop synthesising prose, so
nothing can be invented — every sentence in a ticket traces back to a file in
`data/remediation_kb/`.

---

## Tests

```bash
pytest
```

144 tests, none of which touch the network — enrichment is stubbed and the
research agent is pinned to the TF-IDF backend so nothing downloads a model.

The suite is organised around behaviour worth protecting rather than line
coverage:

| File | What it pins down |
|---|---|
| `test_ingestion.py` | Multi-CVE cells split, informational rows dropped, duplicates collapsed, both formats parse |
| `test_scoring.py` | The core claim: an exploited medium outranks an unexploited critical |
| `test_research.py` | Every sample CVE routes to the right document, and nonsense input is reported as ungrounded rather than matched to the nearest passage |
| `test_reporting.py` | Ticket contents, band thresholds, research text not overwritten |
| `test_comparison.py` | Reordering is detected, agreement is reported honestly, labels are escaped |
| `test_ui.py` | Time estimates err high, empty states give direction, missing data never renders as "None" |
| `test_pipeline.py` | The gate: decisions honoured, threads isolated, and **enrichment does not re-run on resume** |

The retrieval score floor in `agents/research.py` is calibrated against these
tests rather than guessed: across the sample scan the lowest genuine match
scores 0.186 and deliberately nonsense queries top out around 0.134, so the
floor sits at 0.16.

---

## Roadmap

- [x] FAISS research agent for grounded remediation text
- [x] Rank-shift comparison against a severity-only baseline
- [x] Test suite
- [x] Live progress and time estimates during enrichment
- [ ] Persist checkpoints to SQLite so runs survive a restart
- [ ] Track mean-time-to-remediate across runs
- [ ] Optional Jira integration behind the approval gate

---

## The research agent

Fix instructions are the easiest place for an AI tool to quietly lie. Ask a
model "how do I fix CVE-2021-44228" and it will answer confidently, sometimes
with a version number that never shipped. The research agent avoids that by
never generating text at all.

**How it works:**

1. Every `.md` file in `data/remediation_kb/` is split into overlapping ~180-word
   chunks. Overlap matters — a fix instruction often spans a paragraph break, and
   without it the retrieved chunk ends mid-thought.
2. Each chunk is embedded and stored in a FAISS index (`IndexFlatIP` on
   L2-normalised vectors, so inner product is cosine similarity). Flat = exact
   search; approximate indexes only pay off in the tens of thousands of chunks.
3. At query time the finding's CVE ID, plugin name, NVD description and port are
   combined into one query string and matched against the index.
4. The top matches are shown **verbatim, with the source filename and relevance
   score** attached to the ticket.

Because nothing is synthesised, every line in a ticket traces back to a file you
control. If the guidance is wrong, you fix the markdown.

### Two embedding backends

| Backend | Install size | Chosen when |
|---|---|---|
| `sentence-transformers` (all-MiniLM-L6-v2) | ~2.5 GB (pulls PyTorch) | installed |
| TF-IDF via scikit-learn | ~30 MB | fallback |

The project runs out of the box on the TF-IDF path, which scores 7/7 on routing
the sample findings to the right document — a corpus this small and this
domain-specific doesn't need semantic embeddings to work. Install
`sentence-transformers` if you want the semantic path; the agent picks it up
automatically. Force the fallback with `VULNTRIAGE_FORCE_TFIDF=1`.

### Adding your own guidance

Drop a markdown file into `data/remediation_kb/` with front matter:

```markdown
---
title: Short descriptive title
source: Where this came from
applies_to: CVE-2024-1234, CVE-2024-5678
keywords: product, protocol, port 8080
---

# Your guidance here
```

The `applies_to` and `keywords` lines are prepended to every chunk before
embedding, which is what makes a bare CVE ID match strongly. Then tick
**"Rebuild the knowledge-base index"** in the sidebar, or delete `cache/faiss/`.


---

## A note on the interface

The default look for anything security-adjacent is a black terminal with an acid
green accent. This deliberately isn't that.

*Triage* is a term borrowed from emergency medicine — sorting casualties by who
needs attention first, using colour-coded tags. That is a more accurate
description of what this tool does than "hacker console," so the interface takes
its cues from clinical instruments: cool paper, IBM Plex for its institutional
technical register, and restraint everywhere except the triage scale itself,
which is the only saturated colour in the product.

The reasoning is not purely aesthetic. This tool outputs drafts that a person
has to sign off on, and it should read as measured rather than theatrical.
