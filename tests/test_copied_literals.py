"""Issue #1: rules that only fire because they copied an identifier from the dev attack events."""

from __future__ import annotations

import pytest

from sigmaseal.copied_literals import (
    brief_text,
    copied_literal_dependencies,
    copied_literal_findings,
    incidental_tokens,
    stand_in,
)
from sigmaseal.corpus import REFERENCE_RULES, SCENARIOS, log_source_events
from sigmaseal.gate import evaluate_policy_gate
from sigmaseal.schemas import SigmaProposal

SCN01 = SCENARIOS["SCN-01"][0]
SCN05 = SCENARIOS["SCN-05"][0]
CT_DEV = log_source_events("cloudtrail", split="dev")

LAMBDA = """detection:
  sel_api:
    eventSource: lambda.amazonaws.com
    eventName:
      - CreateFunction20150331
      - CreateFunction20150331v2
      - UpdateFunctionCode20150331v2
  sel_role:
    requestParameters.roleArn|re: '{role_re}'
  filter_ci:
    userIdentity.arn|startswith: 'arn:aws:sts::123456789012:assumed-role/github-actions-terraform-deploy/'
    sourceIPAddress: '198.51.100.10'
  condition: sel_api and sel_role and not filter_ci
"""


def _deps(rule: str, brief=SCN01) -> dict[str, list[str]]:
    return copied_literal_dependencies(rule, brief.log_source, CT_DEV, brief_text(brief))


def test_stand_in_keeps_shape() -> None:
    assert len(stand_in("999888777666")) == 12 and stand_in("999888777666").isdigit()
    s = stand_in("PowerUser")
    assert len(s) == 9 and s[0].isupper() and s[5].isupper() and s.isalpha() and s != "PowerUser"


def test_brief_named_and_benign_tokens_are_not_incidental() -> None:
    inc = incidental_tokens("cloudtrail", CT_DEV, brief_text(SCN01))
    assert "poweruser" in inc
    # 'admin' is named by the advisory; the CI account ID also appears in benign events.
    assert "admin" not in inc and "123456789012" not in inc


def test_role_regex_with_copied_poweruser_is_flagged() -> None:
    deps = _deps(LAMBDA.format(role_re="(admin|poweruser)"))
    assert deps and all(toks == ["poweruser"] for toks in deps.values())


def test_role_regex_that_generalizes_is_not_flagged() -> None:
    # Still lists poweruser, but '-exec' also covers the renamed role: no dependency on the copy.
    assert not _deps(LAMBDA.format(role_re="(admin|poweruser|-exec$)"))


def test_hardcoded_external_account_flagged_but_not_our_account_is_fine() -> None:
    copied = """detection:
  sel:
    eventName: CreateGrant
    requestParameters.granteePrincipal|contains:
      - '999888777666'
      - '444455556666'
      - '777766665555'
  condition: sel
"""
    general = """detection:
  sel:
    eventName: CreateGrant
  ours:
    requestParameters.granteePrincipal|contains: ':123456789012:'
  condition: sel and not ours
"""
    assert len(_deps(copied, SCN05)) == 3
    assert not _deps(general, SCN05)


@pytest.mark.parametrize("scn_id", sorted(REFERENCE_RULES))
def test_reference_rules_do_not_depend_on_copied_values(scn_id: str) -> None:
    brief = SCENARIOS[scn_id][0]
    events = log_source_events(brief.log_source, split="dev")
    assert not copied_literal_findings(REFERENCE_RULES[scn_id], brief, events)


def test_gate_blocks_copied_literal_rule() -> None:
    rule = LAMBDA.format(role_re="(admin|poweruser)")
    proposal = SigmaProposal(
        rule_title="Copied literal rule",
        rule_id="COPIED",
        log_source="cloudtrail",
        severity="high",
        mitre_techniques=["T1098"],
        sigma_yaml=rule,
        detection_rationale="Role regex copied from a dev attack event.",
        evasion_considerations=["none"],
        assumptions_and_limitations=["none"],
        ciso_executive_summary="Overfit rule used to prove the copied-literal check works.",
    )
    verdict = evaluate_policy_gate(SCN01, proposal, None)
    assert any("COPIED_ATTACK_LITERAL" in f and "poweruser" in f for f in verdict.failures)
