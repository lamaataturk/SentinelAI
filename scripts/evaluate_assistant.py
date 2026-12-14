"""Evaluate the RAG assistant: retrieval quality (always) and answer checks (with --llm groq).

    python scripts/evaluate_assistant.py --runs outputs/research_context_e2e --pattern "{net}_or.db" \
        --embeddings hf --out outputs/assistant_eval

Questions are generated from each incident's stored messages, so the documents that answer
them are known without labels or human annotation:

| Question | Gold document(s) |
|---|---|
| Which hosts are involved in this incident? | the incident overview |
| What severity was assigned and why? | the incident's current assessment |
| What does <technique> mean and what should I check? | the technique and its playbook |
| What evidence is missing for this incident? | the workflow's missing-evidence statement |
| Which other incidents share a host with this one? | overviews of incidents sharing an IP (multi-hop) |

Retrieval is scored as recall@k and MRR for vector-only, graph-only and hybrid retrieval.
With --llm groq (needs GROQ_API_KEY) every question is also answered and the verifier's
outcome is recorded: share answered, claims accepted / withheld, citations that resolve.
Run databases are opened read-only.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.assistant.assistant import AnalystAssistant, make_llm  # noqa: E402
from sentinelai.assistant.corpus import build_corpus  # noqa: E402
from sentinelai.assistant.retriever import HybridRetriever  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]


def questions_for(messages: list[dict], docs, per_network: int, seed: int = 0) -> list[dict]:
    ids = {d.doc_id for d in docs}
    latest = {}
    for u in (m for m in messages if m["message_type"] == "IncidentUpdate"):
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    open_inc = {i: u for i, u in latest.items() if u["status"] == "open"}
    assessments = {}
    for s in (m for m in messages if m["message_type"] == "Assessment"):
        if s["incident_id"] in open_inc and s["incident_version"] == open_inc[s["incident_id"]]["version"]:
            assessments[s["incident_id"]] = s
    ips = {i: set(u["entities"].get("ips", [])) for i, u in open_inc.items()}
    chosen = sorted(open_inc)
    random.Random(seed).shuffle(chosen)
    qs = []
    for iid in chosen[:per_network]:
        u = open_inc[iid]
        qs.append({"incident_id": iid, "type": "hosts", "question": "Which hosts are involved in this incident?",
                   "gold": [f"incident:{iid}"]})
        if iid in assessments:
            qs.append({"incident_id": iid, "type": "severity", "question": "What severity was assigned and why?",
                       "gold": [f"assessment:{assessments[iid]['message_id']}"]})
        for t in sorted({t["technique_id"] for t in u["candidate_techniques"]})[:1]:
            gold = [g for g in (f"technique:{t}", f"playbook:{t}") if g in ids]
            if gold:
                qs.append({"incident_id": iid, "type": "technique",
                           "question": f"What does {t} mean and what should I check?", "gold": gold})
        if f"workflow:{iid}:missing" in ids:
            qs.append({"incident_id": iid, "type": "missing", "question": "What evidence is missing for this incident?",
                       "gold": [f"workflow:{iid}:missing"]})
        sharing = sorted(f"incident:{j}" for j in open_inc if j != iid and ips[iid] & ips[j])
        if sharing:
            qs.append({"incident_id": iid, "type": "other_incidents",
                       "question": "Which other incidents share a host with this one?", "gold": sharing})
    return qs


def score(ranked: list[str], gold: list[str], k: int) -> dict:
    top = ranked[:k]
    recall = sum(g in top for g in gold) / len(gold)
    rr = next((1.0 / (i + 1) for i, d in enumerate(ranked) if d in gold), 0.0)
    return {"recall": recall, "rr": rr, "hit": float(any(g in top for g in gold))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--pattern", default="{net}_or.db")
    ap.add_argument("--networks", default=",".join(TEST))
    ap.add_argument("--embeddings", default="hf", choices=["hf", "tfidf"])
    ap.add_argument("--per-network", type=int, default=12)
    ap.add_argument("--k", type=int, default=8)
    ap.add_argument("--llm", choices=["none", "groq"], default="none")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "assistant_eval")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows, answers, info = [], [], {}
    for net in [n for n in args.networks.split(",") if n]:
        db = args.runs / args.pattern.format(net=net)
        messages = SharedMemory(str(db)).read()
        t0 = time.perf_counter()
        docs = build_corpus(messages)
        retriever = HybridRetriever(docs, embeddings=args.embeddings)
        info[net] = {**retriever.status, "build_s": round(time.perf_counter() - t0, 1)}
        assistant = AnalystAssistant(retriever, llm=make_llm() if args.llm == "groq" else None, k=args.k)
        for q in questions_for(messages, docs, args.per_network):
            for mode in ("vector", "graph", "hybrid"):
                ranked = [h.doc.doc_id for h in retriever.retrieve(q["question"], q["incident_id"], k=args.k, mode=mode)]
                rows.append({"network": net, "type": q["type"], "mode": mode, **score(ranked, q["gold"], args.k)})
            if args.llm == "groq":
                r = assistant.ask(q["question"], q["incident_id"])
                answers.append({"network": net, "type": q["type"], "status": r["status"], "claims": len(r["claims"]),
                                "withheld": len(r["rejected_claims"]),
                                "cites_gold": any(c["doc_id"] in q["gold"] for cl in r["claims"] for c in cl["citations"])})
    import pandas as pd
    df = pd.DataFrame(rows)
    df.to_csv(args.out / "retrieval_rows.csv", index=False)
    summary = {"embeddings": args.embeddings, "k": args.k, "questions": int(len(df) / 3), "corpus": info,
               "by_mode": df.groupby("mode")[["recall", "rr", "hit"]].mean().round(3).to_dict("index"),
               "by_type_and_mode": {f"{t}|{m}": v for (t, m), v in
                                    df.groupby(["type", "mode"])["recall"].mean().round(3).items()}}
    if answers:
        a = pd.DataFrame(answers)
        a.to_csv(args.out / "answers.csv", index=False)
        summary["answers"] = {"status": a["status"].value_counts().to_dict(),
                              "claims_accepted": int(a["claims"].sum()), "claims_withheld": int(a["withheld"].sum()),
                              "answers_citing_a_gold_document": round(float(a["cites_gold"].mean()), 3)}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: summary[k] for k in ("embeddings", "questions", "by_mode", "by_type_and_mode")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
