"""L-6.2: FastAPI backend for the SentinelAI analyst dashboard.

Run locally (binds to 127.0.0.1 only):

    python -m sentinelai.platform.api

or  python -m uvicorn sentinelai.platform.api:app --host 127.0.0.1 --port 8000

Interactive API docs: http://127.0.0.1:8000/docs

The API reads agent messages through SharedMemory and only ever writes:
  * human review decisions (separate `human_reviews` table),
  * ReportRequest messages + report files through the existing Reporting Agent,
  * analyst alert feedback (`alert_feedback`) and a reset of the adaptive rule
    thresholds (`rule_threshold_log`), and
  * analyst ContainmentAction messages (undo / confirm) and the SIMULATED enforcement
    tables they change (14 Dec 2026). Nothing real is ever blocked or isolated.
  * analyst-reviewed evidence (append-only observation table), after which it runs the
    existing Investigation, Response and Reporting agents on that network so the incident
    is re-rated by the unchanged policy (only when no live replay is running).
It never executes a recommendation.

Every started API needs an administrator login (sentinelai/platform/auth.py). The login page, the
Live Monitor and its event stream are served by sentinelai/platform/web.py on the same port.
"""
from __future__ import annotations

import logging
import os
import threading
from pathlib import Path as Path_
from typing import Literal

from fastapi import FastAPI, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from sentinelai.contracts.messages import DETECTORS, IDS_SOURCES
from sentinelai.platform.config import Settings, load_env_file
from sentinelai.platform.reviews import DECISIONS, MAX_ANALYST_LENGTH, MAX_COMMENT_LENGTH, ReviewError
from sentinelai.platform.service import AssistantUnavailable, Conflict, NotFound, PlatformService
from sentinelai.platform.review_escalation import ReviewError as EvidenceReviewError
from sentinelai.platform.capture_control import ControlError
from sentinelai.platform.explain import explain_incident
from sentinelai.platform.sessions import LiveService
from sentinelai.response.containment import ContainmentError

log = logging.getLogger("sentinelai.api")

API_VERSION = "1.0"
# Identifier formats from the message contract (prefixes) plus a safe character set.
ALERT_ID = r"^alert-[A-Za-z0-9_.-]{1,120}$"
INCIDENT_ID = r"^inc-[A-Za-z0-9_.-]{1,120}$"
ASSESSMENT_ID = r"^assess-[A-Za-z0-9_.-]{1,120}$"
REPORT_ID = r"^repreq-[A-Za-z0-9_-]{1,120}$"
FINDING_ID = r"^fnd-[A-Za-z0-9_-]{1,120}$"
ACTION_ID = r"^act-[0-9a-f]{16}$"
NETWORK = r"^[A-Za-z0-9_.-]{1,100}$"
FINDING_CATEGORIES = ("explained_by_alerts", "overlaps_alerts", "unexplained_suspicious",
                      "unusual_likely_benign", "insufficient_evidence")


class ReviewIn(BaseModel):
    assessment_id: str = Field(pattern=ASSESSMENT_ID)
    recommendation_index: int = Field(ge=0, le=10_000)
    incident_version: int = Field(ge=1, description="Version the analyst saw; must match the assessment")
    decision: Literal["approved", "rejected"]
    comment: str = Field(default="", max_length=MAX_COMMENT_LENGTH)
    analyst: str = Field(default="", max_length=MAX_ANALYST_LENGTH,
                         description="Ignored after a login: the signed-in administrator is recorded.")


class ReviewOut(BaseModel):
    review_id: str
    assessment_id: str
    incident_id: str
    incident_version: int
    recommendation_index: int
    recommendation_ref: str
    recommendation_fingerprint: str
    recommendation_action: str
    decision: str
    comment: str
    analyst: str
    reviewed_at: str
    supersedes: str | None
    created: bool
    note: str = "Decision recorded only. No action was executed."


class ReportIn(BaseModel):
    assessment_id: str = Field(pattern=ASSESSMENT_ID)


class FeedbackIn(BaseModel):
    verdict: Literal["confirmed", "rejected"]
    analyst: str = Field(default="", max_length=MAX_ANALYST_LENGTH, description="Ignored after a login: the signed-in administrator is recorded.")
    comment: str = Field(default="", max_length=MAX_COMMENT_LENGTH)


class RuleResetIn(BaseModel):
    network: str = Field(pattern=NETWORK)
    analyst: str = Field(default="", max_length=MAX_ANALYST_LENGTH)


class EvidenceReviewIn(BaseModel):
    alert_id: str = Field(pattern=ALERT_ID)
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    evidence_ref: str = Field(min_length=1, max_length=300,
                              description="The log you checked, e.g. raw_log:dns-server/queries.log#2022-01-18T13")
    stage_evidence_ref: str | None = Field(default=None, max_length=300,
                                           description="A second, independent log for the Kill Chain stage")
    analyst: str = Field(default="", max_length=MAX_ANALYST_LENGTH, description="Ignored after a login: the signed-in administrator is recorded.")
    apply: bool = True


class ContainmentDecisionIn(BaseModel):
    analyst: str = Field(default="", max_length=MAX_ANALYST_LENGTH, description="Ignored after a login: the signed-in administrator is recorded.")
    comment: str = Field(default="", max_length=MAX_COMMENT_LENGTH)


class LabRunIn(BaseModel):
    scenario: Literal["normal", "port_scan", "dns"]


class AskIn(BaseModel):
    incident_id: str | None = Field(default=None, pattern=INCIDENT_ID,
                                    description="Incident in scope; omit for a general question about the "
                                                "project, the knowledge base and every open incident")
    question: str = Field(min_length=1, max_length=500)


class Health(BaseModel):
    status: str
    api_version: str
    mode: str
    data_source: str


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    # Live mode answers from one monitoring session at a time and follows a capture that starts.
    service = LiveService(settings, PlatformService) if settings.runs_dir else PlatformService(settings)

    def actor(request: Request, typed: str = "") -> str:
        """Who is acting: the signed-in administrator. A name in the request body counts only without a login (tests)."""
        return getattr(request.state, "user", None) or ("" if settings.auth_db else typed)

    app = FastAPI(
        title="SentinelAI Platform API",
        version=API_VERSION,
        description="Read-only access to SentinelAI shared memory, report generation through the "
                    "Reporting Agent, and human review records. Decisions are advisory only.",
    )
    app.state.service = service
    if settings.allowed_hosts:
        # A web page can point its own domain at 127.0.0.1 (DNS rebinding) and send
        # requests here. Those requests carry the page's host name, so they are refused.
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))

    if settings.runs_dir:
        from sentinelai.platform.sessions import ReadSession
        app.add_middleware(ReadSession, live=service)
    from sentinelai.platform.web import add_web
    add_web(app, settings, service, actor)

    # --------------------------------------------------------- error handling
    @app.exception_handler(ControlError)
    async def _control_error(_: Request, exc: ControlError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)})

    @app.exception_handler(NotFound)
    async def _not_found(_: Request, exc: NotFound):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(Conflict)
    async def _conflict(_: Request, exc: Conflict):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(AssistantUnavailable)
    async def _assistant_unavailable(_: Request, exc: AssistantUnavailable):
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    @app.exception_handler(EvidenceReviewError)
    async def _evidence_review_error(_: Request, exc: EvidenceReviewError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)})

    @app.exception_handler(ContainmentError)
    async def _containment_error(_: Request, exc: ContainmentError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)})

    @app.exception_handler(ReviewError)
    async def _review_error(_: Request, exc: ReviewError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)})

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: RequestValidationError):
        problems = [{"field": ".".join(str(p) for p in e["loc"][1:]), "problem": e["msg"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": "invalid request", "errors": problems})

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, exc: Exception):
        log.exception("unhandled error")  # full trace in the server log only
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    # --------------------------------------------------------- system
    @app.get("/api/health", response_model=Health, tags=["system"])
    def health():
        return {"status": "ok", "api_version": API_VERSION, "mode": settings.mode,
                "data_source": service.data_source}

    @app.get("/api/system", tags=["system"])
    def system():
        return service.system_status()

    @app.get("/api/assistant/status", tags=["assistant"])
    def assistant_status():
        return service.assistant_status()

    @app.post("/api/assistant/ask", tags=["assistant"])
    def assistant_ask(body: AskIn):
        """Retrieval-augmented answer about one incident (or a general question when incident_id
        is omitted): cited, verified in code, advisory only. Reads the database; writes nothing to it."""
        return service.ask_assistant(body.incident_id, body.question)

    @app.get("/api/audit", tags=["system"])
    def audit():
        """Tamper-evidence check of the agents' message log (hash chain, read-only)."""
        return service.audit_chain()

    @app.get("/api/stats", tags=["dashboard"])
    def stats():
        return service.stats()

    # --------------------------------------------------------- alerts
    @app.get("/api/alerts", tags=["alerts"])
    def alerts(
        detector: Literal[tuple(sorted(DETECTORS))] | None = None,
        network: str | None = Query(None, max_length=100),
        ids_source: Literal[tuple(sorted(IDS_SOURCES))] | None = None,
        ip: str | None = Query(None, max_length=45),
        rule: str | None = Query(None, max_length=100),
        incident_id: str | None = Query(None, pattern=INCIDENT_ID),
        min_score: float | None = Query(None, ge=0, le=1),
        max_score: float | None = Query(None, ge=0, le=1),
        has_score: bool | None = None,
        q: str | None = Query(None, max_length=200),
        limit: int = Query(500, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        kind: str | None = Query(None, max_length=200),
        severity: Literal["Low", "Medium", "High", "Critical", "none"] | None = None,
        sort: Literal["time", "score", "recent"] = "time",
    ):
        if min_score is not None and max_score is not None and min_score > max_score:
            raise HTTPException(422, "min_score is greater than max_score")
        return service.list_alerts(detector=detector, network=network, ids_source=ids_source, ip=ip,
                                   rule=rule, incident_id=incident_id, min_score=min_score,
                                   max_score=max_score, has_score=has_score, q=q, limit=limit, offset=offset,
                                   kind=kind, severity=severity, sort=sort)

    @app.get("/api/alerts/{alert_id}", tags=["alerts"])
    def alert(alert_id: str = Path(pattern=ALERT_ID)):
        return service.get_alert(alert_id)

    # --------------------------------------------------------- incidents
    @app.get("/api/incidents", tags=["incidents"])
    def incidents():
        return service.list_incidents()

    @app.get("/api/incidents/{incident_id}", tags=["incidents"])
    def incident(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1),
                 compact: bool = False):
        return service.get_incident(incident_id, version, compact=compact)

    @app.get("/api/incidents/{incident_id}/versions", tags=["incidents"])
    def incident_versions(incident_id: str = Path(pattern=INCIDENT_ID)):
        return service.incident_versions(incident_id)

    @app.get("/api/incidents/{incident_id}/evidence", tags=["incidents"])
    def incident_evidence(incident_id: str = Path(pattern=INCIDENT_ID),
                          version: int | None = Query(None, ge=1),
                          limit: int = Query(100, ge=1, le=1000),
                          offset: int = Query(0, ge=0)):
        return service.incident_evidence(incident_id, version, limit=limit, offset=offset)

    @app.get("/api/incidents/{incident_id}/signals", tags=["incidents"])
    def incident_signals(incident_id: str = Path(pattern=INCIDENT_ID),
                         version: int | None = Query(None, ge=1),
                         limit: int = Query(100, ge=1, le=1000),
                         offset: int = Query(0, ge=0)):
        return service.incident_signals(incident_id, version, limit=limit, offset=offset)

    @app.get("/api/incidents/{incident_id}/findings", tags=["incidents"])
    def incident_findings(incident_id: str = Path(pattern=INCIDENT_ID),
                          version: int | None = Query(None, ge=1),
                          limit: int = Query(100, ge=1, le=1000),
                          offset: int = Query(0, ge=0)):
        return service.incident_findings(incident_id, version, limit=limit, offset=offset)

    @app.get("/api/incidents/{incident_id}/alerts", tags=["incidents"])
    def incident_alerts(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1),
                        limit: int | None = Query(None, ge=1, le=5000), offset: int = Query(0, ge=0),
                        sort: Literal["time", "score"] = "time",
                        detector: Literal[tuple(sorted(DETECTORS))] | None = None,
                        kind: str | None = Query(None, max_length=200),
                        alert_id: str | None = Query(None, pattern=ALERT_ID)):
        return service.incident_alerts(incident_id, version, limit=limit, offset=offset, sort=sort,
                                       detector=detector, kind=kind, alert_id=alert_id)

    @app.get("/api/incidents/{incident_id}/timeline", tags=["incidents"])
    def incident_timeline(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1),
                          max_events: int | None = Query(None, ge=1, le=5000)):
        return service.incident_timeline(incident_id, version, max_events=max_events)

    @app.get("/api/incidents/{incident_id}/frameworks", tags=["incidents"])
    def incident_frameworks(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1),
                            max_evidence: int | None = Query(None, ge=1, le=5000)):
        return service.incident_frameworks(incident_id, version, max_evidence=max_evidence)

    @app.get("/api/incidents/{incident_id}/investigation", tags=["incidents"])
    def incident_investigation(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1)):
        return service.incident_investigation(incident_id, version)

    # --------------------------------------------------------- behavioural findings
    @app.get("/api/findings", tags=["findings"])
    def findings(network: str | None = Query(None, max_length=100),
                 category: Literal[FINDING_CATEGORIES] | None = None,
                 host: str | None = Query(None, max_length=100),
                 limit: int | None = Query(None, ge=1, le=5000), offset: int = Query(0, ge=0),
                 sort: Literal["start", "score", "flows", "unalerted"] = "start",
                 sustained: bool | None = None, incident_id: str | None = Query(None, pattern=INCIDENT_ID)):
        return service.list_findings(network=network, category=category, host=host, limit=limit, offset=offset,
                                     sort=sort, sustained=sustained, incident=incident_id)

    @app.get("/api/findings/rollup", tags=["findings"])
    def findings_rollup(network: str | None = Query(None, max_length=100),
                        category: Literal[FINDING_CATEGORIES] | None = None,
                        host: str | None = Query(None, max_length=100),
                        limit: int | None = Query(None, ge=1, le=5000), offset: int = Query(0, ge=0)):
        return service.rollup_findings(network=network, category=category, host=host, limit=limit, offset=offset)

    @app.get("/api/findings/{finding_id}", tags=["findings"])
    def finding(finding_id: str = Path(pattern=FINDING_ID), max_refs: int | None = Query(None, ge=1, le=50000),
                refs_offset: int = Query(0, ge=0)):
        return service.get_finding(finding_id, max_refs=max_refs, refs_offset=refs_offset)

    @app.get("/api/findings/{finding_id}/alerts", tags=["findings"])
    def finding_alerts(finding_id: str = Path(pattern=FINDING_ID), limit: int = Query(50, ge=1, le=1000),
                       offset: int = Query(0, ge=0)):
        return service.finding_alerts(finding_id, limit=limit, offset=offset)

    @app.get("/api/incidents/{incident_id}/assessments", tags=["incidents"])
    def incident_assessments(incident_id: str = Path(pattern=INCIDENT_ID),
                             max_refs: int | None = Query(None, ge=1, le=5000)):
        service.incident_versions(incident_id)  # 404 if the incident does not exist
        return service.list_assessments(incident_id=incident_id, max_refs=max_refs)

    # --------------------------------------------------------- assessments
    @app.get("/api/assessments", tags=["assessments"])
    def assessments(incident_id: str | None = Query(None, pattern=INCIDENT_ID), current_only: bool = False,
                    max_refs: int | None = Query(None, ge=1, le=5000)):
        return service.list_assessments(incident_id=incident_id, current_only=current_only, max_refs=max_refs)

    @app.get("/api/assessments/{assessment_id}", tags=["assessments"])
    def assessment(assessment_id: str = Path(pattern=ASSESSMENT_ID)):
        return service.get_assessment(assessment_id)

    # --------------------------------------------------------- reviews
    @app.get("/api/reviews", tags=["reviews"])
    def reviews(assessment_id: str | None = Query(None, pattern=ASSESSMENT_ID),
                incident_id: str | None = Query(None, pattern=INCIDENT_ID)):
        return service.review_history(assessment_id=assessment_id, incident_id=incident_id)

    @app.get("/api/reviews/pending", tags=["reviews"])
    def pending_reviews():
        return service.pending_reviews()

    @app.post("/api/reviews", response_model=ReviewOut, tags=["reviews"],
              responses={200: {"description": "Same decision already recorded (no new entry)"},
                         201: {"description": "Decision recorded"},
                         404: {"description": "Assessment or recommendation not found"},
                         409: {"description": "Assessment is outdated or the version does not match"}})
    def create_review(body: ReviewIn, response: Response, request: Request):
        review, created = service.record_review(**{**body.model_dump(), "analyst": actor(request, body.analyst)})
        response.status_code = 201 if created else 200
        return {**review, "created": created}

    # --------------------------------------------------------- reports
    @app.get("/api/reports", tags=["reports"])
    def reports():
        return service.list_reports()

    @app.post("/api/reports", status_code=201, tags=["reports"])
    def generate_report(body: ReportIn):
        return service.generate_report(body.assessment_id)

    @app.get("/api/reports/{request_id}", tags=["reports"])
    def report(request_id: str = Path(pattern=REPORT_ID)):
        return service.get_report(request_id)

    @app.get("/api/reports/{request_id}/download", tags=["reports"])
    def download_report(request_id: str = Path(pattern=REPORT_ID)):
        path = service.report_file(request_id)
        return Response(
            content=path.read_bytes(),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{path.name}"',
                     "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/api/reports/{request_id}/pdf", tags=["reports"])
    def download_report_pdf(request_id: str = Path(pattern=REPORT_ID)):
        """The same report file as a PDF, labelled with where its data comes from."""
        name, content = service.report_pdf(request_id)
        return Response(content, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff"})

    # --------------------------------------------------------- validation
    @app.get("/api/reports/{request_id}/evidence", tags=["reports"])
    def download_report_evidence(request_id: str = Path(pattern=REPORT_ID)):
        path = service.report_evidence_file(request_id)
        return Response(path.read_bytes(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{path.name}"'})

    # --------------------------------------------------------- investigation views
    @app.get("/api/run", tags=["system"])
    def run_info():
        return service.insights.run_info()

    @app.get("/api/flows/{flow_id}", tags=["alerts"])
    def flow(flow_id: str = Path(pattern=r"^[A-Za-z0-9_.:-]{1,200}$")):
        found = service.insights.flow(flow_id)
        if found is None:
            if service.settings.mode == "live" and service.flow_ids:
                raise HTTPException(404, f"flow {flow_id} was not stored in this session")
            if service.settings.flows_csv is None:
                raise HTTPException(404, f"no feature file is configured, so flow {flow_id} cannot be shown "
                                         "(set SENTINELAI_FLOWS_CSV)")
            raise HTTPException(404, f"flow {flow_id} is not in the configured feature file")
        return found

    @app.get("/api/incidents/{incident_id}/graph", tags=["incidents"])
    def incident_graph(incident_id: str = Path(pattern=INCIDENT_ID), version: int | None = Query(None, ge=1)):
        return service.insights.incident_graph(incident_id, version)

    @app.get("/api/incidents/{incident_id}/explain", tags=["incidents"])
    def incident_explain(incident_id: str = Path(pattern=INCIDENT_ID)):
        """Why did this happen? Each answer in plain words with the stored evidence behind it."""
        return explain_incident(service.current() if settings.runs_dir else service, incident_id)

    @app.get("/api/detection", tags=["dashboard"])
    def detection():
        return service.insights.detection_stats()

    @app.get("/api/evaluation", tags=["dashboard"])
    def evaluation():
        return service.insights.evaluation()

    @app.get("/api/validation", tags=["validation"])
    def validation():
        return service.validation()

    # --------------------------------------------------------- live features (14 Dec 2026)
    @app.get("/api/live", tags=["live"])
    def live(limit: int = Query(25, ge=1, le=200)):
        return service.operations.live(limit)

    @app.get("/api/rules", tags=["live"])
    def rules():
        return service.operations.rules()

    @app.get("/api/rules/history", tags=["live"])
    def rule_history(network: str | None = Query(None, pattern=NETWORK), limit: int = Query(500, ge=1, le=5000)):
        return service.operations.rule_history(network, limit)

    @app.post("/api/rules/reset", status_code=201, tags=["live"])
    def reset_rules(body: RuleResetIn, request: Request):
        try:
            return service.operations.reset_rules(body.network, actor(request, body.analyst))
        except LookupError as exc:
            raise NotFound(str(exc)) from exc

    @app.post("/api/alerts/{alert_id}/feedback", status_code=201, tags=["live"])
    def alert_feedback(body: FeedbackIn, request: Request, alert_id: str = Path(pattern=ALERT_ID)):
        try:
            return service.operations.alert_feedback(alert_id, body.verdict, actor(request, body.analyst), body.comment)
        except LookupError as exc:
            raise NotFound(str(exc)) from exc

    @app.get("/api/containment", tags=["containment"])
    def containment(incident_id: str | None = Query(None, pattern=INCIDENT_ID)):
        return service.operations.containment(incident_id)

    @app.get("/api/incidents/{incident_id}/containment", tags=["containment"])
    def incident_containment(incident_id: str = Path(pattern=INCIDENT_ID)):
        return service.operations.incident_containment(incident_id)

    @app.post("/api/containment/{action_id}/undo", status_code=201, tags=["containment"])
    def undo_containment(body: ContainmentDecisionIn, request: Request, action_id: str = Path(pattern=ACTION_ID)):
        return service.operations.decide(action_id, "undo", actor(request, body.analyst), body.comment)

    @app.post("/api/containment/{action_id}/approve", status_code=201, tags=["containment"])
    def approve_containment(body: ContainmentDecisionIn, request: Request, action_id: str = Path(pattern=ACTION_ID)):
        return service.operations.decide(action_id, "approve", actor(request, body.analyst), body.comment)

    @app.get("/api/incidents/{incident_id}/review-options", tags=["containment"])
    def review_options(incident_id: str = Path(pattern=INCIDENT_ID)):
        try:
            return service.operations.review_options(incident_id)
        except LookupError as exc:
            raise NotFound(str(exc)) from exc

    @app.post("/api/incidents/{incident_id}/evidence", status_code=201, tags=["containment"])
    def review_evidence(body: EvidenceReviewIn, request: Request, incident_id: str = Path(pattern=INCIDENT_ID)):
        return service.operations.review_evidence(incident_id, body.alert_id, body.technique_id, body.evidence_ref,
                                                  body.stage_evidence_ref, actor(request, body.analyst), body.apply)

    @app.get("/api/timing", tags=["live"])
    def timing(max_incidents: int = Query(200, ge=1, le=5000)):
        return service.operations.timing_report(max_incidents)

    @app.get("/api/meta/decisions", tags=["system"])
    def decisions():
        return {"decisions": list(DECISIONS)}

    # --------------------------------------------------------- Demo Mode reset (demo mode only)
    demo_lock = threading.Lock()

    @app.post("/api/demo/reset", tags=["demo"])
    def demo_reset():
        """Rebuild the DEMO database from the fixtures (the state the presentation starts from).
        Refused on any other mode; init_demo itself refuses a database that is not marked as fixtures."""
        if settings.mode != "demo":
            raise HTTPException(404, "the demo reset is only available on the demo-mode API")
        import importlib.util
        script = Path_(__file__).resolve().parents[2] / "scripts" / "init_demo.py"
        spec = importlib.util.spec_from_file_location("sentinelai_init_demo", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with demo_lock:
            try:
                result = module.initialise(Path_(settings.db_path), Path_(settings.reports_dir), reset=True,
                                           log=lambda *_: None, extras=True)
            except module.InitError as exc:
                raise HTTPException(409, str(exc)) from exc
            # every cache of the old demo state is dropped (counts can be equal before and after)
            for key in list(service.__dict__):         # demo mode: always a plain PlatformService
                if key.endswith("_cache") or key in ("flow_ids", "_findings_state", "knowledge"):
                    service.__dict__.pop(key, None)
            service.operations._timing_cache = None
            service.insights._flows.clear() if hasattr(service.insights, "_flows") else None
        return {"reset": True, **result}

    # --------------------------------------------------------- Attack Simulation Lab (lab mode only)
    lab_state: dict = {"runner": None, "error": None}
    lab_lock = threading.Lock()

    def _lab_runner():
        if settings.mode != "lab":
            raise HTTPException(404, "the Attack Simulation Lab is only available on the lab-mode API")
        with lab_lock:
            if lab_state["runner"] is None:
                from sentinelai.lab.runner import LabRunner
                model = os.environ.get("SENTINELAI_LAB_MODEL") or str(
                    Path_(__file__).resolve().parents[2] / "outputs" / "malak_random_forest.joblib")
                if not Path_(model).is_file():
                    raise HTTPException(503, f"no trained model bundle at {model}")
                lab_state["runner"] = LabRunner(settings, model)
        return lab_state["runner"]

    if settings.mode == "lab":
        from sentinelai.lab.runner import ensure_lab_tables
        from sentinelai.platform.metadata import set_meta
        from sentinelai.platform.shared_memory import SharedMemory
        Path_(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
        SharedMemory(str(settings.db_path)).initialize()       # pages work before the first run
        ensure_lab_tables(settings.db_path)
        set_meta(settings.db_path, "data_source", "lab_synthetic")

    @app.get("/api/lab/scenarios", tags=["lab"])
    def lab_scenarios():
        from sentinelai.lab.generator import SCENARIOS, SOURCE_LABEL
        return {"available": settings.mode == "lab", "source": SOURCE_LABEL,
                "items": [{"scenario": k, **v} for k, v in SCENARIOS.items()]}

    @app.get("/api/lab/runs", tags=["lab"])
    def lab_runs(limit: int = Query(20, ge=1, le=200)):
        from sentinelai.lab.runner import list_runs
        if settings.mode != "lab":
            raise HTTPException(404, "the Attack Simulation Lab is only available on the lab-mode API")
        return {"items": list_runs(settings.db_path, limit=limit)}

    @app.get("/api/lab/runs/{run_id}/flows", tags=["lab"])
    def lab_run_flows(run_id: str = Path(pattern=r"^labrun-\d{1,6}$"), limit: int = Query(12, ge=1, le=200)):
        from sentinelai.lab.runner import run_flows
        if settings.mode != "lab":
            raise HTTPException(404, "the Attack Simulation Lab is only available on the lab-mode API")
        return run_flows(settings.db_path, run_id, limit=limit)

    @app.post("/api/lab/runs", status_code=201, tags=["lab"])
    def lab_run(body: LabRunIn):
        runner = _lab_runner()
        try:
            run = runner.run(body.scenario)
        except RuntimeError as exc:
            raise HTTPException(500, str(exc)) from exc
        service.__dict__.pop("flow_ids", None)          # the new synthetic flows can now be referenced
        return run

    return app


def main():
    import uvicorn

    load_env_file()                      # GROQ_API_KEY etc. from the project's .env (shell wins)
    settings = Settings.from_env()
    if settings.api_host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("API is bound to %s without TLS: anyone on that network can read the login", settings.api_host)
    app = create_app(settings)
    if os.environ.get("SENTINELAI_ASSISTANT_WARMUP", "0") == "1":
        # Optional: build the assistant's index now. Without it the index is built when the assistant is
        # first opened, so a presentation start does not load an embedding model twice.
        threading.Thread(target=app.state.service.warm_assistant, name="assistant-warmup", daemon=True).start()
    # access lines of a page that refreshes every second would hide the messages that matter
    uvicorn.run(app, host=settings.api_host, port=settings.api_port, timeout_graceful_shutdown=2,
                access_log=os.environ.get("SENTINELAI_ACCESS_LOG") == "1")


def __getattr__(name):  # `uvicorn sentinelai.platform.api:app` builds the app on first use
    if name == "app":
        load_env_file()
        return create_app()
    raise AttributeError(name)


if __name__ == "__main__":
    main()
