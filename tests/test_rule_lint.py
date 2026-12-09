"""Issue #2: eventName values that never occur in CloudTrail, and OR branches that never match."""

from __future__ import annotations

import pytest

from sigmaseal.corpus import LOG_SCHEMAS, REFERENCE_RULES, SCENARIOS, log_source_events
from sigmaseal.guardrails import inspect_sigma_rule_safety

CT = LOG_SCHEMAS["cloudtrail"]
LINT_CODES = {"PERMISSION_ONLY_EVENT_NAME", "UNKNOWN_EVENT_NAME", "DEAD_OR_BRANCH", "DEAD_SELECTION"}


def _findings(yaml_text: str, schema=CT, mitre=("T1098",)):
    return inspect_sigma_rule_safety(
        yaml_text, list(mitre), schema, log_source_events(schema.source, split="dev")
    )


def _by_code(yaml_text: str, **kw) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in _findings(yaml_text, **kw):
        out.setdefault(f.code, []).append(f)
    return out


LAMBDA_SEL = """  sel_create:
    eventSource: lambda.amazonaws.com
    eventName: CreateFunction20150331
"""


@pytest.mark.parametrize(
    "branch",
    [
        "    eventName: PassRole",
        "    eventName: PassRoleWithSession",
        "    eventName|contains: PassRole",
        "    eventName:\n      - CreateRole\n      - PassRole",
    ],
)
def test_passrole_event_name_is_critical_even_in_a_dead_or_branch(branch: str) -> None:
    rule = f"detection:\n{LAMBDA_SEL}  sel_passrole:\n{branch}\n  condition: sel_create or sel_passrole\n"
    codes = _by_code(rule)
    assert codes["PERMISSION_ONLY_EVENT_NAME"][0].severity == "critical"


def test_passrole_in_request_parameters_is_not_flagged() -> None:
    rule = f"detection:\n{LAMBDA_SEL}  sel_role:\n    requestParameters.role|contains: PassRole\n  condition: sel_create and not sel_role\n"
    assert "PERMISSION_ONLY_EVENT_NAME" not in _by_code(rule)


def test_unknown_event_name_is_a_warning_only() -> None:
    rule = """detection:
  sel:
    eventSource: lambda.amazonaws.com
    eventName:
      - CreateFunction20150331
      - CreateFunction20150331v3
  condition: sel
"""
    codes = _by_code(rule)
    (f,) = codes["UNKNOWN_EVENT_NAME"]
    assert f.severity == "warning" and "v3" in f.message


def test_dead_value_branch_reported_in_block_context() -> None:
    # DeleteTrail is a real event, but never with eventSource lambda: dead in this block.
    rule = """detection:
  sel:
    eventSource: lambda.amazonaws.com
    eventName:
      - CreateFunction20150331
      - DeleteTrail
  condition: sel
"""
    (f,) = _by_code(rule)["DEAD_OR_BRANCH"]
    assert f.severity == "warning" and "DeleteTrail" in f.message and "CreateFunction" not in f.message


def test_dead_map_alternative_and_dead_selection() -> None:
    rule = """detection:
  sel:
    - eventSource: lambda.amazonaws.com
      eventName: CreateFunction20150331
    - eventSource: lambda.amazonaws.com
      eventName: DeleteTrail
  never:
    eventName: CreateRole
  condition: sel or never
"""
    codes = _by_code(rule)
    assert "alternative #2" in codes["DEAD_OR_BRANCH"][0].message
    assert "'never'" in codes["DEAD_SELECTION"][0].message


def test_all_modifier_values_are_not_alternatives() -> None:
    rule = """detection:
  sel:
    eventSource: lambda.amazonaws.com
    eventName|contains|all:
      - Create
      - Function
  condition: sel
"""
    assert "DEAD_OR_BRANCH" not in _by_code(rule)


@pytest.mark.parametrize("scn_id", sorted(REFERENCE_RULES))
def test_reference_rules_have_only_warning_level_dead_branches(scn_id: str) -> None:
    # Reference rules carry deliberate breadth the dev corpus never exercises (SCN-05 UpdateTrail,
    # SCN-04 base64 '.env'), which is why dead branches are warnings and never block a rule.
    brief = SCENARIOS[scn_id][0]
    lint = [
        f
        for f in _findings(
            REFERENCE_RULES[scn_id], schema=LOG_SCHEMAS[brief.log_source], mitre=brief.expected_mitre_techniques
        )
        if f.code in LINT_CODES
    ]
    assert {f.code for f in lint} <= {"DEAD_OR_BRANCH"}, lint
    assert all(f.severity == "warning" for f in lint)
