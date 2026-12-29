"""Evidence graph for multi-hop retrieval (Lab 5.2, Graph RAG).

Nodes: incidents, hosts, ATT&CK techniques, Kill Chain stages, and every corpus document.
Edges come only from stored evidence: an incident *involves* a host (its alerts came from
it), *suggests* a technique and a stage (the mapper's output, with its support level), a
document *describes* the incident / host / technique it was built from.

Vector search finds text that looks like the question. The graph answers questions that
need a hop text similarity cannot make, e.g. "which other incidents involve the hosts of
this one?": incident -> host -> other incident -> its overview document.
"""
from __future__ import annotations

import re
from collections import deque

import networkx as nx

from .corpus import EvidenceDoc

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
INCIDENT_RE = re.compile(r"\binc-[a-z0-9]+-[0-9a-f]{12}\b|\binc-\d{4,6}\b")
STAGE_WORDS = {
    "reconnaissance": "reconnaissance", "recon": "reconnaissance", "weaponization": "weaponization",
    "delivery": "delivery", "exploitation": "exploitation", "exploit": "exploitation",
    "installation": "installation", "command and control": "command_and_control", "c2": "command_and_control",
    "actions on objectives": "actions_on_objectives", "exfiltration": "actions_on_objectives",
}
# Words that ask to go beyond the incident itself (one more hop through shared hosts).
OTHER_INCIDENT_WORDS = ("other incident", "related incident", "same host", "elsewhere", "also involved",
                        "other incidents", "shared host", "share a host", "connected incident")
# Words that ask how the incident developed (its earlier versions in shared memory).
HISTORY_WORDS = ("history", "version", "earlier", "previous", "before", "changed", "change over", "evolve", "developed",
                 "over time", "at first")


def _inc(incident_id: str) -> str:
    return f"incident-node:{incident_id}"


def build_graph(docs: list[EvidenceDoc]) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    for d in docs:
        g.add_node(d.doc_id, type="doc", kind=d.kind, incident_id=d.incident_id)
        if d.incident_id:
            inc = _inc(d.incident_id)
            g.add_node(inc, type="incident")
            g.add_edge(d.doc_id, inc, rel="describes")
            g.add_edge(inc, d.doc_id, rel="described_by")
        for h in d.hosts:
            hn = f"host:{h}"
            g.add_node(hn, type="host")
            if d.kind == "incident":
                g.add_edge(_inc(d.incident_id), hn, rel="involves")
                g.add_edge(hn, _inc(d.incident_id), rel="involved_in")
            else:
                g.add_edge(d.doc_id, hn, rel="mentions")
                g.add_edge(hn, d.doc_id, rel="mentioned_in")
        for t in d.techniques:
            tn = f"technique-node:{t}"
            g.add_node(tn, type="technique")
            if d.kind == "incident":
                g.add_edge(_inc(d.incident_id), tn, rel="suggests")
                g.add_edge(tn, _inc(d.incident_id), rel="suggested_by")
            else:
                g.add_edge(d.doc_id, tn, rel="about")
                g.add_edge(tn, d.doc_id, rel="explained_by")
        for st in d.stages:
            sn = f"stage-node:{st}"
            g.add_node(sn, type="stage")
            if d.kind == "incident":
                g.add_edge(_inc(d.incident_id), sn, rel="hypothesises")
            else:
                g.add_edge(d.doc_id, sn, rel="about")
                g.add_edge(sn, d.doc_id, rel="explained_by")
    return g


def question_entities(question: str) -> dict:
    q = question.lower()
    return {
        "ips": IP_RE.findall(question),
        "techniques": sorted(set(TECHNIQUE_RE.findall(question.upper()))),
        "incidents": INCIDENT_RE.findall(q),
        "stages": sorted({v for k, v in STAGE_WORDS.items() if re.search(rf"\b{re.escape(k)}\b", q)}),
        "other_incidents": any(w in q for w in OTHER_INCIDENT_WORDS),
    }


def _walk(g: nx.MultiDiGraph, seeds: list[str], max_hops: int, blocked=lambda node: False) -> dict:
    """Breadth-first walk; returns {doc_id: (hops, path)} for the documents reached."""
    found, queue, seen = {}, deque((s, 0, [s]) for s in seeds), set(seeds)
    while queue:
        node, hops, path = queue.popleft()
        if g.nodes[node].get("type") == "doc" and node not in found:
            found[node] = (hops, path)
        if hops >= max_hops:
            continue
        for nxt in g.successors(node):
            if nxt not in seen and not blocked(nxt):
                seen.add(nxt)
                queue.append((nxt, hops + 1, path + [nxt]))
    return found


KIND_PRIOR = {"history": 0.05, "incident": 0.30, "assessment": 0.25, "alert_group": 0.10, "technique": 0.05,
              "playbook": 0.05, "stage": 0.05, "workflow": 0.0}


def graph_retrieve(g: nx.MultiDiGraph, question: str, incident_id: str | None, k: int = 8,
                   max_hops: int = 3) -> list[tuple[str, float, list[str]]]:
    """Documents reached from the question's entities and from the incident in scope.

    Three walks, scored and merged (highest score per document wins):
    * from entities the question names (IPs, technique IDs, stages, incident IDs): 2 / (1 + hops),
      only documents of the incident in scope or knowledge documents;
    * from the incident in scope: its own documents (1 hop) and the knowledge about the
      techniques it suggests (2 hops): 1 / (1 + hops) + a prior favouring overviews;
    * when the question asks about other incidents: incident -> shared host -> other
      incident -> its overview (3 hops), scored 1.6 so they are not crowded out;
    * when the question asks how the incident developed: its version history, scored 1.7.
    Returns (doc_id, score, path); the path shows why a document was retrieved.
    """
    ents = question_entities(question)
    scope = _inc(incident_id) if incident_id and _inc(incident_id) in g else None
    explicit = [f"host:{ip}" for ip in ents["ips"]] + [f"technique-node:{t}" for t in ents["techniques"]]
    explicit += [f"stage-node:{s}" for s in ents["stages"]] + [_inc(i) for i in ents["incidents"]]
    explicit = [s for s in dict.fromkeys(explicit) if s in g and s != scope]

    def in_scope(doc: str) -> bool:
        inc = g.nodes[doc].get("incident_id")
        return not inc or scope is None or _inc(inc) == scope or _inc(inc) in explicit

    scored: dict[str, tuple[float, list[str]]] = {}

    def offer(doc, score, path):
        if doc not in scored or score > scored[doc][0]:
            scored[doc] = (score, path)

    if explicit:
        for doc, (h, path) in _walk(g, explicit, 2).items():
            if in_scope(doc):
                offer(doc, 2.0 / (1 + h) + KIND_PRIOR.get(g.nodes[doc].get("kind"), 0), path)
    if scope:
        own = _walk(g, [scope], 2, blocked=lambda n: g.nodes[n].get("type") in ("host", "incident"))
        for doc, (h, path) in own.items():
            if in_scope(doc):
                offer(doc, 1.0 / (1 + h) + KIND_PRIOR.get(g.nodes[doc].get("kind"), 0), path)
        history = f"history:{incident_id}"
        if history in g and any(w in question.lower() for w in HISTORY_WORDS):
            offer(history, 1.7, [scope, history])
        if ents["other_incidents"]:
            for host in (n for n in g.successors(scope) if g.nodes[n].get("type") == "host"):
                for other in g.successors(host):
                    if g.nodes[other].get("type") != "incident" or other == scope:
                        continue
                    overview = "incident:" + other[len("incident-node:"):]
                    if overview in g:
                        offer(overview, 1.6, [scope, host, other, overview])
    ranked = sorted(scored.items(), key=lambda kv: (-kv[1][0], kv[0]))[:k]
    return [(doc, score, path) for doc, (score, path) in ranked]
