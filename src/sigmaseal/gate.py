"""Independent deterministic Policy & Deployment Readiness Gate."""

from __future__ import annotations

from sigmaseal.copied_literals import copied_literal_findings
from sigmaseal.corpus import LOG_SCHEMAS, log_source_events
from sigmaseal.guardrails import compute_approval_hash, inspect_sigma_rule_safety
from sigmaseal.sigma_metadata import metadata_problems
from sigmaseal.schemas import (
    GateVerdict,
    ReplayReport,
    SigmaProposal,
    ThreatBrief,
)


def evaluate_policy_gate(
    brief: ThreatBrief,
    proposal: SigmaProposal | None,
    replay_report: ReplayReport | None,
) -> GateVerdict:
    """Independently verify schema, MITRE, safety guardrails, and replay metrics."""
    checks_passed: list[str] = []
    failures: list[str] = []

    if proposal is None:
        return GateVerdict(
            status="BLOCKED_BY_POLICY_GATE",
            passed=False,
            failures=["No Sigma proposal was produced."],
            requires_human_approval=True,
            siem_push_executed=False,
        )

    if proposal.log_source != brief.log_source:
        failures.append(
            f"Log source mismatch: proposal used '{proposal.log_source}' instead of '{brief.log_source}'."
        )
    else:
        checks_passed.append("log_source_matches_brief")

    guardrail_findings = inspect_sigma_rule_safety(
        sigma_yaml=proposal.sigma_yaml,
        mitre_techniques=proposal.mitre_techniques,
        schema=LOG_SCHEMAS.get(brief.log_source),
        # Same dev reference events the agent's guardrail used, so a rule marked
        # ready_to_submit is not re-judged on a different event distribution.
        reference_events=log_source_events(brief.log_source, split="dev"),
    )
    # Metamorphic: rename incidental identifiers in dev attack events; the rule must still fire.
    guardrail_findings.extend(
        copied_literal_findings(
            proposal.sigma_yaml, brief, log_source_events(brief.log_source, split="dev")
        )
    )
    critical_guardrails = [f for f in guardrail_findings if f.severity == "critical"]
    if critical_guardrails:
        for finding in critical_guardrails:
            failures.append(f"Guardrail [{finding.code}]: {finding.message}")
    else:
        checks_passed.append("guardrails_clean")

    meta_problems = metadata_problems(
        proposal.sigma_yaml, brief.log_source, proposal.mitre_techniques
    )
    if meta_problems:
        failures.append(f"Sigma metadata inconsistent (SIEM routing/coverage): {meta_problems}")
    else:
        checks_passed.append("sigma_logsource_and_attack_tags_canonical")

    # Require at least one expected MITRE technique to be covered when specified in brief.
    if brief.expected_mitre_techniques:
        overlap = set(proposal.mitre_techniques) & set(brief.expected_mitre_techniques)
        if not overlap:
            failures.append(
                f"MITRE alignment missing: expected at least one of {brief.expected_mitre_techniques}, got {proposal.mitre_techniques}."
            )
        else:
            checks_passed.append("mitre_alignment_verified")

    if replay_report is None or not replay_report.syntax_valid:
        err = replay_report.syntax_error if replay_report else "Replay did not execute"
        failures.append(f"Sigma syntax/compile failure: {err}")
    else:
        checks_passed.append("sigma_syntax_valid")

        if replay_report.unknown_fields:
            failures.append(
                f"Hallucinated/unknown schema fields: {replay_report.unknown_fields}"
            )
        else:
            checks_passed.append("all_fields_in_siem_schema")

        if replay_report.combined_recall < 1.0:
            failures.append(
                f"Incomplete held-out attack/evasion recall ({replay_report.combined_recall:.0%}); "
                f"missed events: {replay_report.missed_attack_ids}"
            )
        else:
            checks_passed.append("heldout_attack_and_evasion_recall_100pct")

        if replay_report.false_positive_rate > 0.0:
            failures.append(
                f"Held-out benign false positives ({replay_report.false_positive_rate:.0%}); "
                f"matched benign events: {replay_report.false_positive_ids}"
            )
        else:
            checks_passed.append("heldout_zero_benign_false_positives")

    passed = len(failures) == 0
    return GateVerdict(
        status=(
            "APPROVED_FOR_HITL_REVIEW" if passed else "BLOCKED_BY_POLICY_GATE"
        ),
        passed=passed,
        checks_passed=checks_passed,
        failures=failures,
        guardrail_findings=guardrail_findings,
        requires_human_approval=True,
        siem_push_executed=False,
        approval_hash=(
            compute_approval_hash(brief.scenario_id, proposal.sigma_yaml)
            if passed
            else None
        ),
    )
