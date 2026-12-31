
from pathlib import Path
import re
from datetime import datetime, timezone

from sentinelai.contracts.messages import validate_message
from sentinelai.reporting import summary
from sentinelai.reporting.traceability import EvidenceValidator
from sentinelai.response.containment import containment_report

class ReportingAgent:
    """L-4 Reporting Agent.

    detail_limit: incidents with at most this many alerts list every alert (the
    original format). Larger incidents get grouped summary sections and every alert
    with its evidence references goes to <request_id>.evidence.csv next to the report
    (sentinelai/reporting/summary.py).
    """

    def __init__(self, output_dir="reports", flow_ids=None, detail_limit=50):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.reports = {}
        self.validator = EvidenceValidator()
        self.flow_ids = flow_ids
        self.detail_limit = int(detail_limit)

    def run(self, message, memory):

        if validate_message(message):
            raise ValueError("Invalid message")

        if message["message_type"] != "ReportRequest":
            raise ValueError("Expected a ReportRequest")

        if message["format"] != "markdown":
            raise ValueError("Only Markdown is currently supported")
        
        validation = self.validator.validate(
            memory, self.flow_ids
        )

        if not validation["valid"]:
            raise ValueError(
                "Evidence validation failed: "
                + "; ".join(validation["errors"])
            )
        
        incident_id = message["incident_id"]
        assessment_id = message["assessment_id"]

        assessment = memory.get(assessment_id)

        if assessment is None:
            raise ValueError("Assessment not found")

        if (
            assessment["message_type"] != "Assessment"
            or assessment["incident_id"] != incident_id
        ):
            raise ValueError("Assessment does not match incident")

        incident = memory.latest_incident(incident_id)

        if incident is None:
            raise ValueError("Incident not found")

        if assessment["incident_version"] != incident["version"]:
            raise ValueError(
                "Assessment does not match latest incident version"
            )

        alerts = []
        missing_alerts = []
        # One read of the stored Alerts instead of one query per alert ID
        # (a real incident can hold tens of thousands of alerts).
        stored_alerts = {
            alert["message_id"]: alert for alert in memory.read("Alert")
        }

        for alert_id in incident["alert_ids"]:
            alert = stored_alerts.get(alert_id)

            if alert and alert["message_type"] == "Alert":
                alerts.append(alert)
            else:
                missing_alerts.append(alert_id)

        alerts.sort(key=lambda alert: alert["first_seen"])

        request_id = message["message_id"]

        if not re.fullmatch(r"[A-Za-z0-9_-]+", request_id):
            raise ValueError("Invalid report filename")

        export_name = None
        if len(alerts) > self.detail_limit:
            export_name = f"{request_id}.evidence.csv"
            summary.write_evidence_export(alerts, self.output_dir / export_name)

        report = self.generate_report(
            incident,
            assessment,
            alerts,
            missing_alerts,
            request_id,
            export_name=export_name,
            reviews=self._reviews(memory, assessment_id),
        )
        report += "\n## 11. Evidence Validation\n\n"
        report += "- Stored-message validation: Passed\n"

        if validation["flow_references_checked"]:
            report += "- Flow reference validation: Passed\n"
        else:
            report += "- Flow reference validation: Not performed\n"

        report += "- Detection rule definitions: Not verified\n"
        report += (
            "- Reference validation does not confirm "
            "the correctness of cybersecurity interpretations.\n"
        )
        report += self._containment_section(memory, incident_id)
    
        path = self.output_dir / f"{request_id}.md"
        path.write_text(report, encoding="utf-8")

        self.reports[request_id] = path

        return path

    @staticmethod
    def _reviews(memory, assessment_id):
        """The analyst's latest decision per recommendation index, from the human_reviews table
        in the same shared-memory file (empty when there is no table or no decision)."""
        db_path = getattr(memory, "db_path", None)
        if db_path is None:
            return {}
        from sentinelai.platform.reviews import ReviewStore
        try:
            return ReviewStore(db_path).current(assessment_id)
        except Exception:                       # a report must not fail on the review table
            return {}

    @staticmethod
    def _containment_section(memory, incident_id):
        """Section 12 (only when the Response Agent acted): the containment report."""
        from sentinelai.response.lab_firewall import firewall_state

        db_path = getattr(memory, "db_path", None)
        text = containment_report(memory, incident_id, firewall_state(db_path) if db_path else None)
        if not text:
            return ""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        body = text.split("\n", 1)[1]           # drop the stand-alone title
        body = body.replace("\n## ", "\n### ")
        simulated = " (simulated)" if "Actions taken (simulated)" in body else ""   # not after a real lab block
        return (f"\n## 12. Containment Actions{simulated}\n\n"
                f"Status when this report was written ({now}). The Response Center shows the current status.\n" + body)

    def generate_report(
        self,
        incident,
        assessment,
        alerts,
        missing_alerts,
        request_id,
        export_name=None,
        reviews=None,
    ):

        incident_id = incident["incident_id"]
        assessment_id = assessment["message_id"]

        incident_ref = f"[Incident: {incident_id}]"
        assessment_ref = f"[Assessment: {assessment_id}]"

        lines = [
            "# SentinelAI Incident Report",
            "",
            f"**Incident:** {incident_id}",
            f"**Incident version:** {incident['version']}",
            f"**Assessment:** {assessment_id}",
            f"**Report request:** {request_id}",
            "**Classification:** Possible security incident",
            "",
            "## 1. Incident Overview",
            "",
            f"- Network: {incident['network']} {incident_ref}",
            f"- Start: {incident['start_time']} {incident_ref}",
            f"- End: {incident['end_time']} {incident_ref}",
            f"- Confidence: {incident['confidence']} {incident_ref}",
            "",
        ]

        if export_name:
            lines.extend(summary.conclusions(incident, assessment, len(alerts)))
            lines.extend(summary.summary_sections(incident, alerts, export_name))

        else:
            lines.extend(self._detailed_sections(alerts))

        lines.extend(self._finding_sections(incident, incident_ref, export_name))

        lines.extend([
            "## 6. Severity Assessment",
            "",
            f"**Assigned severity:** "
            f"{assessment['severity']} {assessment_ref}",
            f"**Policy:** "
            f"{assessment['policy_rule_id']} {assessment_ref}",
            "",
        ])

        for reason in assessment["severity_reasons"]:
            lines.append(f"- {reason} {assessment_ref}")

        lines.extend(self._triage_section(assessment, assessment_ref))
        lines.extend(self._risk_section(assessment, assessment_ref))

        return "\n".join(self._closing_sections(
            lines, incident, assessment, missing_alerts, incident_ref, assessment_ref, reviews or {}
        )) + "\n"

    @staticmethod
    def _triage_section(assessment, assessment_ref):
        """Advisory triage (optional): facts, model estimates and hypotheses kept apart."""
        triage = assessment.get("triage")
        if not triage:
            return []
        label = {"observed_fact": "Observed fact", "model_estimate": "Model estimate",
                 "hypothesis": "Hypothesis (to check)"}
        lines = [
            "",
            "### Triage priority (model estimate, not a verdict)",
            "",
            f"- Priority: P{triage['priority']} ({triage['assessment'].replace('_', ' ')}); "
            f"severity above is unchanged by it. {assessment_ref}",
        ]
        share = triage.get("expected_attack_share")
        if share:
            lines.append(
                f"- Model estimate: expected attack share {share['estimate']:.0%} "
                f"(90% interval {share['low']:.0%}-{share['high']:.0%}) over "
                f"{triage['alerts_estimated']:,} of {triage['alerts']:,} alerts. {assessment_ref}")
        for reason in triage.get("reasons", []):
            refs = ", ".join(reason.get("evidence_refs", [])[:3])
            lines.append(f"- {label.get(reason['kind'], reason['kind'])}: {reason['text']} "
                         f"(evidence: {refs}) {assessment_ref}")
        for note in triage.get("limitations", []):
            lines.append(f"- Limitation: {note} {assessment_ref}")
        return lines

    @staticmethod
    def _risk_section(assessment, assessment_ref):
        """Uncertainty-aware risk (optional): evidence confidence, potential impact, missing telemetry."""
        risk = assessment.get("risk")
        if not risk:
            return []
        label = {"observed_fact": "Observed fact", "model_estimate": "Model estimate",
                 "hypothesis": "Hypothesis (to check)"}
        lines = [
            "",
            "### Risk assessment (evidence-based, separate from severity)",
            "",
            f"- Category: {risk['category'].replace('_', ' ')}; evidence confidence {risk['evidence_confidence']}; "
            f"potential impact {risk['potential_impact']}. Severity above is unchanged by it. {assessment_ref}",
        ]
        for reason in risk.get("reasons", []):
            refs = ", ".join(reason.get("evidence_refs", [])[:3])
            lines.append(f"- {label.get(reason['kind'], reason['kind'])}: {reason['text']} "
                         f"(evidence: {refs}) {assessment_ref}")
        return lines

    @staticmethod
    def _detailed_sections(alerts):
        """Sections 2 and 3 with one entry per alert (incidents up to detail_limit)."""
        lines = ["## 2. Event Timeline", ""]

        if not alerts:
            lines.append("No referenced alerts are available.")

        for alert in alerts:
            ref = f"[Alert: {alert['message_id']}]"

            lines.append(
                f"- {alert['first_seen']}: "
                f"{alert['summary']} {ref}"
            )

        lines.extend([
            "",
            "## 3. Evidence and Detection Results",
            "",
        ])

        for alert in alerts:
            ref = f"[Alert: {alert['message_id']}]"

            score = alert["rf_score"]

            if score is None:
                score = "Not available"

            rules = ", ".join(alert["rule_hits"]) or "None recorded"

            evidence = ", ".join(alert["evidence_refs"])

            lines.extend([
                f"### {alert['message_id']}",
                f"- Source IP: {alert['src_ip']} {ref}",
                f"- Destination IP: {alert['dst_ip']} {ref}",
                f"- Detector: {alert['detector']} {ref}",
                f"- Random Forest score: {score} {ref}",
                f"- Rule hits: {rules} {ref}",
                f"- Evidence references: {evidence} {ref}",
                "",
            ])

        return lines

    @staticmethod
    def _finding_sections(incident, incident_ref, export_name):
        """Sections 4 and 5: techniques and Kill Chain stages with their evidence."""
        lines = []

        lines.extend([
            "## 4. Possible MITRE ATT&CK Techniques",
            "",
        ])

        if not incident["candidate_techniques"]:
            lines.append("No candidate techniques recorded.")

        for technique in incident["candidate_techniques"]:
            refs = summary.refs_line(technique["evidence_refs"], export_name)

            lines.append(
                f"- Possible {technique['technique_id']} "
                f"({technique['name']}) — "
                f"support: {technique['support']}. "
                f"Evidence: {refs}. {incident_ref}"
            )

        lines.extend([
            "",
            "## 5. Cyber Kill Chain Assessment",
            "",
        ])

        if not incident["stage_hypotheses"]:
            lines.append("Attack progression is undetermined.")

        for stage in incident["stage_hypotheses"]:
            refs = summary.refs_line(stage["evidence_refs"], export_name)

            lines.append(
                f"- Possible stage: {stage['stage']} — "
                f"support: {stage['support']}. "
                f"Evidence: {refs}. {incident_ref}"
            )

        lines.append("")
        return lines

    @staticmethod
    def _closing_sections(lines, incident, assessment, missing_alerts, incident_ref, assessment_ref,
                          reviews=None):
        """Sections 7 to 10, appended to lines. reviews: the latest analyst decision per
        recommendation index (ReviewStore.current), shown with the recommendation it decides."""
        reviews = reviews or {}
        lines.extend([
            "",
            "## 7. Defensive Recommendations",
            "",
        ])

        if not assessment["recommendations"]:
            lines.append("No recommendations recorded.")

        decided = []
        for index, recommendation in enumerate(assessment["recommendations"]):
            lines.extend([
                f"- Suggested action: "
                f"{recommendation['action']} {assessment_ref}",
                f"  - Reason: "
                f"{recommendation['reason']} {assessment_ref}",
                "  - Human approval required: Yes",
            ])
            review = reviews.get(index)
            if review and review.get("recommendation_action") in (None, recommendation["action"]):
                decided.append((recommendation, review))
                lines.append(f"  - Analyst decision: {review['decision']} by "
                             f"{review.get('analyst') or 'an unnamed analyst'} at {review['reviewed_at']}"
                             + (f" ({review['comment']})" if review.get("comment") else "")
                             + f" [Review: {review['review_id']}]")
            else:
                lines.append("  - Analyst decision: pending")

        total = len(assessment["recommendations"])
        if reviews and total:
            pending = total - len(decided)
            status = ("reviewed" if pending == 0 else "partially reviewed") + \
                f" ({len(decided)} of {total} decided, {pending} pending)"
            status_line = f"**Review status:** {status} [Human review]"
        else:
            status_line = f"**Review status:** {assessment['review_status']} {assessment_ref}"

        lines.extend([
            "",
            status_line,
            "",
            "## 8. Uncertainty and Missing Evidence",
            "",
            f"- {incident['uncertainty_notes']} {incident_ref}",
        ])

        for alert_id in missing_alerts:
            lines.append(
                f"- Missing referenced alert: "
                f"{alert_id} {incident_ref}"
            )

        lines.extend([
            "",
            "## 9. Possible Benign Explanations",
            "",
            "The following are general alternative explanations "
            "for analyst consideration, not observed findings:",
            "",
            "- Authorized security monitoring.",
            "- Scheduled maintenance or software updates.",
            "- Legitimate employee or application activity.",
            "",
            "## 10. Human Review",
            "",
            "This report describes a possible security incident. "
            "A human analyst must review the evidence before "
            "making a final determination or approving actions.",
        ])
        if decided:
            lines.extend(["", "Analyst decisions recorded when this report was generated:", ""])
            for recommendation, review in decided:
                lines.append(f"- {recommendation['action']}: {review['decision']} by "
                             f"{review.get('analyst') or 'an unnamed analyst'} at {review['reviewed_at']}"
                             + (f". Comment: {review['comment']}" if review.get("comment") else "")
                             + f" [Review: {review['review_id']}]")
        else:
            lines.extend(["", "No analyst decision had been recorded when this report was generated."])

        return lines
