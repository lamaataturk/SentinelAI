# Proposal (not implemented): a language model on top of the investigation workflow

Phase 3 kept the workflow deterministic. This note records where a language model could add value and
the constraints it would need; nothing here exists in the code.

## Where it could help

* Turning the typed statements of one investigation (`/api/incidents/{id}/investigation`) into a short
  narrative for an analyst or a report.
* Answering an analyst's follow-up question ("which hosts did 172.17.130.196 contact before the scan?")
  by choosing and calling existing read-only API endpoints.

## Architecture

```
analyst question ──► LLM (tool use) ──► read-only API tools: incident, alerts (paged), findings (paged),
                                         finding links, investigation, timeline
                   ◄── typed statements with evidence refs ◄──┘
LLM answer = rephrased statements + the evidence refs it used; checked before display
```

## Constraints

1. Input is only the workflow's typed statements and API responses; the model gets no free-text
   instruction from stored data (alert summaries are data, quoted, never followed).
2. Every sentence of the output must cite evidence refs that appear in its input; a post-check rejects
   any sentence without one, and any ID, IP, port or number not present in the input.
3. The statement kind is carried through: a model observation or hypothesis can never be rephrased as a
   verified detection or a conclusion; `analyst_conclusion` stays human-only.
4. Unavailable telemetry stays unavailable: the model may not infer users, processes, URLs or files.
5. Read-only tools only; no write to the message store, reviews or incidents.

## How it would be evaluated

Faithfulness (share of sentences whose refs support them, checked automatically and by hand on a sample),
kind preservation, and analyst time on a fixed set of incidents against the plain workflow view.
