"""Analyst assistant: retrieval-augmented, cited and verified answers about one incident.

    from sentinelai.assistant import build_assistant
    assistant = build_assistant(messages)                 # messages = SharedMemory(db).read()
    assistant.ask("Which hosts are involved and why are they linked?", incident_id="inc-fox-…")

Optional dependencies (requirements-rag.txt): langchain, langchain-groq, langchain-chroma,
langchain-huggingface, sentence-transformers, chromadb, langsmith, networkx.
See docs/research/rag_assistant.md.
"""
from __future__ import annotations

from pathlib import Path


def build_assistant(messages: list[dict], *, findings=None, index_dir: Path | str | None = None,
                    embeddings=None, llm="auto", trace_path=None, with_workflow: bool = True,
                    include_project: bool = False, reviews=None, reports=None, signal_summary=None,
                    containment_status=None):
    from .assistant import AnalystAssistant
    from .corpus import build_corpus
    from .retriever import HybridRetriever

    docs = build_corpus(messages, findings=findings, with_workflow=with_workflow, include_project=include_project,
                        reviews=reviews, reports=reports, signal_summary=signal_summary, containment_status=containment_status)
    return AnalystAssistant(HybridRetriever(docs, index_dir=index_dir, embeddings=embeddings),
                            llm=llm, trace_path=trace_path)


__all__ = ["build_assistant"]
