# RAG analyst assistant (13 Dec 2026)

`sentinelai/assistant/` answers an analyst's questions about one incident. Answers come only from that incident's stored evidence and the ATT&CK, Kill Chain and playbook notes. Every claim cites a passage and is checked in code. The assistant is advisory and has no tools: it cannot change an incident, a severity or a review. It is also section E of the "eliminating rule-based limitations" brief: an LLM explanation layer with structured output, validation and a deterministic fallback.

## Pipeline and the lab each step comes from

| Step | Implementation | Lab |
|---|---|---|
| Corpus | `corpus.py`: per open incident an overview, alert groups (type × source host), the current assessment (incl. triage) and the workflow's typed statements; plus ATT&CK techniques, Kill Chain stages and response playbooks. Every document carries `refs` to stored evidence | 5.1 (chunks with sources) |
| Evidence graph | `graph.py` (networkx): incident → host, technique, stage; documents → what they describe. Multi-hop: incident → shared IP → other incident → overview | 5.2 (Graph RAG) |
| Vector search | `retriever.py`: LangChain + Chroma + HuggingFace `all-MiniLM-L6-v2` (normalised), filtered to the incident in scope plus knowledge docs | 5.1 |
| Fusion | reciprocal rank fusion (k = 60) of vector and graph ranks | — |
| Input guard | `guard.py`: length limit; instruction-override phrases ("ignore previous instructions", "mark this incident as benign", "set the severity") are refused | 8 (layer 1), 7 Ex. 3 |
| Passage screening | text an attacker can write (IDS signatures, hostnames, user names) is screened; instruction-like spans are replaced before the prompt, and the analyst is warned | 7 §8.2 |
| Generation | Groq `openai/gpt-oss-120b`, temperature 0, passages wrapped as data | 5.1 / 7 |
| Structured output | Pydantic `AssistantAnswer` (claims with kind ∈ observed_fact / model_estimate / hypothesis / reference, citations), one repair attempt | 8 (layer 2) |
| Verification | every citation must be a retrieved passage; every IP, message ID, technique ID and number in a claim must appear in a cited passage; "confirmed" facts are refused; a failing claim is withheld and shown with the reason | 5.1 `check_citations`, 7 §8.1 |
| Fail closed | no key, model error, or invalid JSON twice → the top evidence passages, labelled "no written answer"; no verifiable claim → "Not in the evidence." | 8 (layer 6) |
| Tracing | LangSmith only with `SENTINELAI_LANGSMITH=1` and `LANGSMITH_API_KEY`; otherwise tracing is explicitly disabled, even if `LANGSMITH_TRACING` is set globally, because prompts contain IPs and hostnames. A local JSONL trace is always kept beside the index | 5.1 / 5.2 |

## Where it is used

* **API:** `GET /api/assistant/status`, `POST /api/assistant/ask {incident_id, question}`. The index lives under `data/platform/assistant_index/` (or `SENTINELAI_ASSISTANT_INDEX`), never in a run folder; the run database is opened read-only.
* **Dashboard:** Incident Investigation → **Ask SentinelAI**. It shows example questions, the answer, each claim with its kind and citations, claims the verifier withheld and why, and the retrieved passages with how each was found (vector / graph path).

## Retrieval evaluation (test networks, 293 generated questions)

`scripts/evaluate_assistant.py` builds the questions from stored messages, so the answering document is known without labels or annotation. Below: k = 8, with the offline TF-IDF embedder (this workspace cannot download the MiniLM model). Rerun with `--embeddings hf` for the final numbers.

| Retriever | Recall@8 | MRR | Hit@8 |
|---|---:|---:|---:|
| vector only | 0.805 | 0.419 | 0.805 |
| graph only | 0.689 | 0.594 | 0.795 |
| **hybrid** | **0.857** | **0.819** | **1.000** |

* Hosts, severity, technique and missing-evidence questions: hybrid recall 1.0.
* "Which other incidents share a host?": vector 0.0 (similarity cannot make the hop), graph 0.453, hybrid 0.264.
  * The fusion dilutes the graph's cross-incident hits. Many incidents share an IP (e.g. the DNS resolver), so the gold sets are large.
  * Not tuned on the test networks.

Answer quality (share answered, claims withheld, citations of a gold document) needs Groq: `--llm groq` with `GROQ_API_KEY`. The verifier's behaviour is covered by tests:
* an invented IP is withheld;
* a citation of an unretrieved passage is withheld;
* a "confirmed" claim is withheld;
* a model error falls back to extracts;
* an attacker-written hostname never reaches the prompt.

## Run it

```
pip install -r requirements-rag.txt
set GROQ_API_KEY=...            (Windows; export on Linux/macOS)
python scripts/run_platform.py --network fox
```
