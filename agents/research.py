"""
Research agent
--------------
Replaces the placeholder remediation text with passages actually retrieved from
a corpus of vendor remediation guidance.

Why this matters: if you ask a language model "how do I fix CVE-2021-44228" and
let it answer from memory, you get a confident answer that may cite a version
number that never existed. Grounding the answer in retrieved text means every
sentence in the output can be traced back to a document you control.

How it works:

    documents (data/remediation_kb/*.md)
        -> split into overlapping chunks
        -> embed each chunk into a vector
        -> store vectors in a FAISS index
        -> at query time, embed the finding and pull the nearest chunks

Two embedding backends, chosen automatically:

    sentence-transformers  (preferred)  real semantic embeddings, ~2.5GB install
    TF-IDF via scikit-learn (fallback)  lexical only, ~30MB, works fine on a
                                        corpus this size and this domain-specific

Both feed the same FAISS index. The fallback exists so the project runs on a
machine where you'd rather not download PyTorch.
"""

import os
import pickle
import re
from pathlib import Path

import numpy as np

try:
    import faiss
except ImportError:  # pragma: no cover
    raise ImportError("faiss-cpu is required. Run: pip install faiss-cpu")

KB_DIR = Path(__file__).resolve().parent.parent / "data" / "remediation_kb"
INDEX_DIR = Path(__file__).resolve().parent.parent / "cache" / "faiss"
INDEX_DIR.mkdir(parents=True, exist_ok=True)

INDEX_PATH = INDEX_DIR / "kb.index"
META_PATH = INDEX_DIR / "kb_meta.pkl"

EMBED_MODEL = "all-MiniLM-L6-v2"   # small, fast, good enough for this corpus
CHUNK_WORDS = 180
CHUNK_OVERLAP = 40
TOP_K = 3


# ------------------------------------------------------------ document loading

def _parse_front_matter(text: str):
    """Pull the --- YAML-ish header off a markdown file. Returns (meta, body)."""
    meta = {}
    body = text

    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            for line in parts[1].strip().splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
            body = parts[2].strip()

    return meta, body


def _chunk(text: str, size: int = CHUNK_WORDS, overlap: int = CHUNK_OVERLAP):
    """
    Sliding window over words. Overlap matters: a fix instruction often spans a
    paragraph boundary, and without overlap the retrieved chunk can end
    mid-thought.
    """
    words = text.split()
    if len(words) <= size:
        return [text]

    chunks, start = [], 0
    while start < len(words):
        chunks.append(" ".join(words[start:start + size]))
        start += size - overlap
        if start >= len(words) - overlap:
            break

    return chunks


def load_documents(kb_dir: Path = KB_DIR) -> list:
    """Read every .md in the KB into a flat list of chunk records."""
    if not kb_dir.exists():
        raise FileNotFoundError(f"Knowledge base directory not found: {kb_dir}")

    records = []

    for path in sorted(kb_dir.glob("*.md")):
        meta, body = _parse_front_matter(path.read_text(encoding="utf-8"))

        for i, chunk in enumerate(_chunk(body)):
            # Prepend the doc's metadata to every chunk before indexing. Without
            # this, searching for a bare CVE ID matches poorly -- the ID appears
            # once in the header and nowhere in the body prose.
            indexed_text = " ".join(filter(None, [
                meta.get("title", ""),
                meta.get("applies_to", ""),
                meta.get("keywords", ""),
                chunk,
            ]))

            records.append({
                "text": chunk,              # what we show the user
                "indexed_text": indexed_text,  # what we embed
                "source": path.name,
                "title": meta.get("title", path.stem),
                "applies_to": meta.get("applies_to", ""),
                "keywords": meta.get("keywords", ""),
                "chunk_id": i,
            })

    return records


# --------------------------------------------------------------- embedding

class _SentenceTransformerBackend:
    name = "sentence-transformers"

    def __init__(self):
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer(EMBED_MODEL)

    def fit_transform(self, texts):
        return self._encode(texts)

    def transform(self, texts):
        return self._encode(texts)

    def _encode(self, texts):
        vecs = self.model.encode(texts, convert_to_numpy=True,
                                 show_progress_bar=False)
        vecs = vecs.astype("float32")
        faiss.normalize_L2(vecs)   # so inner product == cosine similarity
        return vecs


class _TfidfBackend:
    name = "tf-idf"

    def __init__(self):
        from sklearn.feature_extraction.text import TfidfVectorizer
        self.vec = TfidfVectorizer(
            stop_words="english",
            ngram_range=(1, 2),
            max_features=8000,
            sublinear_tf=True,
        )
        self._fitted = False

    def fit_transform(self, texts):
        mat = self.vec.fit_transform(texts)
        self._fitted = True
        return self._to_faiss(mat)

    def transform(self, texts):
        if not self._fitted:
            raise RuntimeError("TF-IDF backend used before fitting")
        return self._to_faiss(self.vec.transform(texts))

    @staticmethod
    def _to_faiss(mat):
        arr = np.asarray(mat.todense(), dtype="float32")
        faiss.normalize_L2(arr)
        return arr


def _pick_backend(prefer_semantic: bool = True):
    """sentence-transformers if it's installed and wanted, else TF-IDF."""
    if prefer_semantic and os.environ.get("VULNTRIAGE_FORCE_TFIDF") != "1":
        try:
            return _SentenceTransformerBackend()
        except Exception:
            pass
    return _TfidfBackend()


# ------------------------------------------------------------------ the index

class RemediationIndex:
    """FAISS index over the remediation knowledge base."""

    def __init__(self, prefer_semantic: bool = True):
        self.backend = _pick_backend(prefer_semantic)
        self.index = None
        self.records = []

    # ---- build / persist ----

    def build(self, kb_dir: Path = KB_DIR):
        self.records = load_documents(kb_dir)
        if not self.records:
            raise ValueError(f"No documents found in {kb_dir}")

        vectors = self.backend.fit_transform([r["indexed_text"] for r in self.records])

        # Inner product on L2-normalised vectors == cosine similarity.
        # Flat index = exact search. The corpus is small; approximate search
        # (IVF/HNSW) would only pay off in the tens of thousands of chunks.
        self.index = faiss.IndexFlatIP(vectors.shape[1])
        self.index.add(vectors)

        return self

    def save(self):
        faiss.write_index(self.index, str(INDEX_PATH))
        with open(META_PATH, "wb") as fh:
            pickle.dump({"records": self.records, "backend": self.backend}, fh)

    def load(self) -> bool:
        """Returns True if a usable index was loaded from disk."""
        if not (INDEX_PATH.exists() and META_PATH.exists()):
            return False
        try:
            self.index = faiss.read_index(str(INDEX_PATH))
            with open(META_PATH, "rb") as fh:
                blob = pickle.load(fh)
            self.records = blob["records"]
            self.backend = blob["backend"]
            return True
        except Exception:
            return False

    # ---- query ----

    def search(self, query: str, k: int = TOP_K) -> list:
        if self.index is None:
            raise RuntimeError("Index not built or loaded")

        qvec = self.backend.transform([query])
        scores, idxs = self.index.search(qvec, min(k, len(self.records)))

        hits = []
        for score, idx in zip(scores[0], idxs[0]):
            if idx < 0:
                continue
            rec = dict(self.records[idx])
            rec["score"] = float(score)
            hits.append(rec)

        return hits


_INDEX = None


def get_index(rebuild: bool = False, prefer_semantic: bool = True) -> RemediationIndex:
    """Module-level singleton so we build the index once per process."""
    global _INDEX

    if _INDEX is not None and not rebuild:
        return _INDEX

    idx = RemediationIndex(prefer_semantic=prefer_semantic)

    if not rebuild and idx.load():
        _INDEX = idx
        return _INDEX

    idx.build()
    idx.save()
    _INDEX = idx
    return _INDEX


# ------------------------------------------------------- query construction

def build_query(finding) -> str:
    """
    What we actually search for. Combining the CVE ID, the plugin name and the
    NVD description works better than any one alone: the CVE ID matches the
    `applies_to` metadata, while the descriptive text matches the prose of the
    fix instructions.
    """
    parts = [finding.name]

    if finding.cve_id:
        parts.append(finding.cve_id)
    if finding.nvd_description:
        parts.append(finding.nvd_description[:400])
    elif finding.scanner_description:
        parts.append(finding.scanner_description[:400])

    # Port is a surprisingly strong lexical signal -- the KB docs mention
    # "port 445", "port 22" etc. in their keyword lines.
    if finding.port and finding.port != "0":
        parts.append(f"port {finding.port}")

    return " ".join(parts)


# ------------------------------------------------------------- main entrypoint

# Below this a "match" is noise. The two backends produce very different score
# distributions -- cosine similarity on real embeddings sits far higher than
# TF-IDF cosine on a sparse vocabulary -- so the floor differs per backend.
#
# The TF-IDF floor is calibrated, not guessed: across the sample scan the
# lowest-scoring genuine match is 0.186, while deliberately nonsense queries top
# out around 0.134. 0.16 sits in that gap. See tests/test_research.py.
MIN_SCORE = {
    "sentence-transformers": 0.30,
    "tf-idf": 0.16,
}

# Keep only hits scoring at least this fraction of the best hit's score.
RELATIVE_CUTOFF = 0.55


def research_finding(finding, index: RemediationIndex, k: int = TOP_K) -> dict:
    """
    Retrieve grounded remediation guidance for one finding.

    Returns {"summary": str, "sources": [...], "grounded": bool}.
    Nothing here is generated -- the summary is assembled from retrieved text
    plus the scanner's own solution field, so every claim is traceable.
    """
    floor = MIN_SCORE.get(index.backend.name, 0.16)
    hits = [h for h in index.search(build_query(finding), k=k) if h["score"] >= floor]

    # Relative cutoff. An absolute floor alone still lets weak tail matches
    # through -- if the top hit scores 0.35 and the fourth scores 0.06, that
    # fourth one is a different topic and pollutes the ticket. Keep only what's
    # in the same league as the best match.
    if hits:
        best = hits[0]["score"]
        hits = [h for h in hits if h["score"] >= best * RELATIVE_CUTOFF]

    if not hits:
        fallback = (finding.scanner_solution or "").strip()
        return {
            "summary": (
                fallback or
                "No matching guidance in the knowledge base and no scanner "
                "solution text. Consult the vendor advisory for this CVE."
            ),
            "sources": [],
            "grounded": False,
        }

    blocks = []

    # Scanner's own words first -- it knows the specific host, the KB doesn't.
    scanner_soln = (finding.scanner_solution or "").strip()
    if scanner_soln and scanner_soln.lower() not in ("n/a", "none", ""):
        blocks.append(f"**Scanner recommendation**\n{scanner_soln}")

    blocks.append("**Retrieved guidance**")
    for h in hits:
        snippet = re.sub(r"\s+", " ", h["text"]).strip()
        blocks.append(f"[{h['title']} — {h['source']}, relevance {h['score']:.2f}]\n{snippet}")

    return {
        "summary": "\n\n".join(blocks),
        "sources": [
            {"title": h["title"], "file": h["source"], "score": round(h["score"], 3)}
            for h in hits
        ],
        "grounded": True,
    }


def research_all(findings: list, only_priorities=None, rebuild: bool = False,
                 prefer_semantic: bool = True) -> list:
    """
    Attach grounded remediation text to findings.

    only_priorities limits the work to the bands you care about -- retrieving
    for every low-severity finding is wasted effort when no ticket is drafted
    for them anyway.
    """
    index = get_index(rebuild=rebuild, prefer_semantic=prefer_semantic)
    targets = only_priorities or {"critical", "high"}

    for f in findings:
        if f.priority not in targets:
            continue

        result = research_finding(f, index)
        f.remediation_summary = result["summary"]
        f.research_sources = result["sources"]
        f.research_grounded = result["grounded"]

    return findings


def backend_name() -> str:
    """Which embedding backend is actually in use -- shown in the UI."""
    try:
        return get_index().backend.name
    except Exception:
        return "unavailable"
