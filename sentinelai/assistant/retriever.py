"""Hybrid retrieval: Chroma vector search (Lab 5.1) fused with graph retrieval (Lab 5.2).

* Vector: LangChain + Chroma + HuggingFace ``sentence-transformers/all-MiniLM-L6-v2``
  (normalised), the same stack as the labs. Results are restricted to the incident in
  scope plus the knowledge documents (ATT&CK, Kill Chain, playbooks).
* Graph: multi-hop walk from the question's entities (graph.py).
* Fusion: reciprocal rank fusion (RRF, k = 60), a standard rank-level merge that needs no
  score calibration between the two retrievers.

When the embedding model cannot be loaded (no internet on first use, no torch), the
retriever falls back to TF-IDF vectors fitted on the corpus and says so in ``status`` so
the answer is never silently produced by a different setup.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .corpus import EvidenceDoc, corpus_fingerprint
from .graph import build_graph, graph_retrieve

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
RRF_K = 60


class TfidfEmbeddings:
    """LangChain-compatible embeddings from TF-IDF fitted on the corpus (offline fallback)."""

    def __init__(self, texts: list[str], max_features: int = 2048):
        from sklearn.feature_extraction.text import TfidfVectorizer
        self._vec = TfidfVectorizer(max_features=max_features, ngram_range=(1, 2), sublinear_tf=True,
                                    token_pattern=r"(?u)\b[\w.:-]+\b").fit(texts or ["empty"])

    def _embed(self, texts):
        m = self._vec.transform(texts).toarray().astype(float)
        norms = np.linalg.norm(m, axis=1, keepdims=True)
        m = np.divide(m, norms, out=np.zeros_like(m), where=norms > 0)
        return m.tolist()

    def embed_documents(self, texts):
        return self._embed(list(texts))

    def embed_query(self, text):
        return self._embed([text])[0]


def make_embeddings(texts: list[str], prefer: str | None = None):
    """(embeddings, description). prefer: "hf" (default), "tfidf", or an Embeddings object."""
    prefer = prefer or os.environ.get("SENTINELAI_EMBEDDINGS", "hf")
    if not isinstance(prefer, str):
        return prefer, type(prefer).__name__
    if prefer == "hf":
        try:
            from langchain_huggingface import HuggingFaceEmbeddings
            emb = HuggingFaceEmbeddings(model_name=EMBEDDING_MODEL, encode_kwargs={"normalize_embeddings": True})
            emb.embed_query("warm-up")
            return emb, EMBEDDING_MODEL
        except Exception as exc:  # noqa: BLE001 - reported, then the fallback is used
            return TfidfEmbeddings(texts), f"tfidf-fallback ({type(exc).__name__}: {str(exc)[:120]})"
    return TfidfEmbeddings(texts), "tfidf"


@dataclass
class Hit:
    doc: EvidenceDoc
    score: float
    via: list[str] = field(default_factory=list)     # "vector", "graph"
    graph_path: list[str] = field(default_factory=list)


class HybridRetriever:
    def __init__(self, docs: list[EvidenceDoc], index_dir: Path | str | None = None, embeddings=None):
        from langchain_chroma import Chroma

        self.docs = {d.doc_id: d for d in docs}
        self.fingerprint = corpus_fingerprint(docs)
        self.graph = build_graph(docs)
        self.embeddings, self.embedding_name = make_embeddings([d.text for d in docs], embeddings)
        persist = None
        if index_dir is not None:
            persist = Path(index_dir) / f"{self.fingerprint}-{_slug(self.embedding_name)}"
            if persist.exists() and not (persist / ".complete").exists():
                shutil.rmtree(persist)                      # an interrupted build is rebuilt
        # One collection per corpus and embedder: Chroma's in-memory client is shared within a
        # process, so a fixed name would mix corpora (and vector sizes) between instances.
        name = f"ev-{self.fingerprint}-{_slug(self.embedding_name)}"[:60].strip("-")
        self.store = Chroma(collection_name=name, embedding_function=self.embeddings,
                            persist_directory=str(persist) if persist else None,
                            collection_metadata={"hnsw:space": "cosine"})
        if (persist is None and self.store._collection.count() == 0) or (
                persist is not None and not (persist / ".complete").exists()):
            ids = list(self.docs)
            for start in range(0, len(ids), 500):
                batch = [self.docs[i] for i in ids[start:start + 500]]
                self.store.add_texts([d.text for d in batch], ids=[d.doc_id for d in batch],
                                     metadatas=[{"kind": d.kind, "incident_id": d.incident_id} for d in batch])
            if persist is not None:
                (persist / ".complete").write_text(self.fingerprint)
        self.status = {"embeddings": self.embedding_name, "documents": len(self.docs),
                       "graph_nodes": self.graph.number_of_nodes(), "graph_edges": self.graph.number_of_edges(),
                       "fingerprint": self.fingerprint}

    def vector(self, question: str, incident_id: str | None, k: int) -> list[tuple[str, float]]:
        where = {"incident_id": {"$in": [incident_id, ""]}} if incident_id else None
        results = self.store.similarity_search_with_relevance_scores(question, k=k, filter=where)
        return [(doc.metadata.get("id") or doc.id, float(score)) for doc, score in results]

    def retrieve(self, question: str, incident_id: str | None = None, k: int = 8, mode: str = "hybrid") -> list[Hit]:
        vec = self.vector(question, incident_id, k * 2) if mode in ("hybrid", "vector") else []
        gra = graph_retrieve(self.graph, question, incident_id, k=k * 2) if mode in ("hybrid", "graph") else []
        fused: dict[str, Hit] = {}
        for rank, (doc_id, _) in enumerate(vec):
            if doc_id not in self.docs:
                continue
            hit = fused.setdefault(doc_id, Hit(self.docs[doc_id], 0.0))
            hit.score += 1.0 / (RRF_K + rank + 1)
            hit.via.append("vector")
        for rank, (doc_id, _, path) in enumerate(gra):
            hit = fused.setdefault(doc_id, Hit(self.docs[doc_id], 0.0))
            hit.score += 1.0 / (RRF_K + rank + 1)
            hit.via.append("graph")
            hit.graph_path = path
        return sorted(fused.values(), key=lambda h: (-h.score, h.doc.doc_id))[:k]


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in text.split(" ")[0])[:40]
