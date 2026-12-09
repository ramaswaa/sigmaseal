"""Static lints for conditions that can never match real telemetry (GitHub issue #2).

- IAM permission-only actions used as a CloudTrail `eventName`: `iam:PassRole` is checked when
  another API (e.g. Lambda CreateFunction) is called with a role; it is never logged as its own
  event, so a selection keyed on it can never fire. Critical.
- `eventName` literals not in a small bundled catalog of known CloudTrail event names for the
  scenarios' services. The catalog is incomplete, so this is a warning only.
- Dead OR branches: an alternative (a value in a field's list, a map in a list-of-maps block, or a
  positively used block) that matches no reference event in context. Usually harmless breadth
  (e.g. an extra API version), sometimes a sign the author misread the telemetry. Warning only.
"""

from __future__ import annotations

from typing import Any

from sigmaseal.schemas import GuardrailFinding, TelemetryEvent
from sigmaseal.sigma_engine import _eval_selection_block, _parse_field_key

# Prefix match: PassRole and invented variants such as PassRoleWithSession.
PERMISSION_ONLY_EVENT_PREFIXES = ("passrole",)

# Known CloudTrail eventName values for the services the scenarios cover. Not exhaustive:
# unknown names are reported as warnings, never blocked.
KNOWN_CLOUDTRAIL_EVENT_NAMES = frozenset(
    {
        # lambda.amazonaws.com (management events carry the API-version suffix)
        "CreateFunction20150331",
        "CreateFunction20150331v2",
        "UpdateFunctionCode20150331",
        "UpdateFunctionCode20150331v2",
        "UpdateFunctionConfiguration20150331",
        "UpdateFunctionConfiguration20150331v2",
        "GetFunction20150331",
        "GetFunction20150331v2",
        "GetFunctionConfiguration20150331v2",
        "ListFunctions20150331",
        "GetPolicy20150331",
        "GetPolicy20150331v2",
        "AddPermission20150331",
        "AddPermission20150331v2",
        "DeleteFunction20150331",
        "ListTags20170331",
        "CreateFunctionUrlConfig",
        "Invoke",
        # kms.amazonaws.com
        "CreateGrant",
        "ListGrants",
        "RevokeGrant",
        "RetireGrant",
        "PutKeyPolicy",
        "GetKeyPolicy",
        "Decrypt",
        "Encrypt",
        "GenerateDataKey",
        "ScheduleKeyDeletion",
        "DisableKey",
        # cloudtrail.amazonaws.com
        "StopLogging",
        "StartLogging",
        "DeleteTrail",
        "UpdateTrail",
        "CreateTrail",
        "PutEventSelectors",
        "LookupEvents",
        # iam.amazonaws.com
        "CreateRole",
        "AttachRolePolicy",
        "PutRolePolicy",
        "UpdateAssumeRolePolicy",
    }
)

_EXACT_MODIFIERS: set[str] = set()


def _values(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _field_maps(block: Any) -> list[dict[str, Any]]:
    if isinstance(block, dict):
        return [block]
    if isinstance(block, list):
        return [m for m in block if isinstance(m, dict)]
    return []


def event_name_findings(blocks: dict[str, Any], log_source: str | None) -> list[GuardrailFinding]:
    """Lint eventName literals (CloudTrail only) in every detection block."""
    if log_source not in (None, "cloudtrail"):
        return []
    findings: list[GuardrailFinding] = []
    for name, block in blocks.items():
        for field_map in _field_maps(block):
            for raw_key, value in field_map.items():
                try:
                    field, mods = _parse_field_key(raw_key)
                except ValueError:
                    continue
                if field != "eventName":
                    continue
                for v in _values(value):
                    lit = str(v)
                    if any(p in lit.lower() for p in PERMISSION_ONLY_EVENT_PREFIXES):
                        findings.append(
                            GuardrailFinding(
                                code="PERMISSION_ONLY_EVENT_NAME",
                                severity="critical",
                                message=(
                                    f"Block '{name}' matches eventName '{lit}', but iam:PassRole is a "
                                    "permission check, never its own CloudTrail event. Detect the API "
                                    "that passes the role (e.g. CreateFunction with a role parameter)."
                                ),
                            )
                        )
                    elif mods == _EXACT_MODIFIERS and lit not in KNOWN_CLOUDTRAIL_EVENT_NAMES:
                        findings.append(
                            GuardrailFinding(
                                code="UNKNOWN_EVENT_NAME",
                                severity="warning",
                                message=(
                                    f"Block '{name}' matches eventName '{lit}', which is not in the "
                                    "bundled catalog of CloudTrail event names; check it is real."
                                ),
                            )
                        )
    return findings


def _matches_any(block: Any, events: list[TelemetryEvent]) -> bool:
    try:
        return any(_eval_selection_block(e.payload, block) for e in events)
    except ValueError:
        return True  # unsupported modifier: the replay compiler reports it; don't guess here


def dead_branches(block: Any, events: list[TelemetryEvent]) -> list[str]:
    """OR alternatives inside one block that match no event, each evaluated in its block context."""
    dead: list[str] = []
    maps = _field_maps(block)
    multi = isinstance(block, list) and len(maps) > 1
    for i, field_map in enumerate(maps):
        if multi and not _matches_any(field_map, events):
            dead.append(f"alternative #{i + 1}")
            continue
        for raw_key, value in field_map.items():
            if not isinstance(value, list) or len(value) < 2:
                continue
            try:
                _, mods = _parse_field_key(raw_key)
            except ValueError:
                continue
            if "all" in mods:
                continue  # values are AND-ed, not alternatives
            for v in value:
                if not _matches_any({**field_map, raw_key: v}, events):
                    dead.append(f"{raw_key}: {v}")
    return dead


def dead_branch_findings(
    blocks: dict[str, Any],
    polarity: dict[str, set[bool]],
    reference_events: list[TelemetryEvent],
) -> list[GuardrailFinding]:
    """Warn about positively used blocks, or OR alternatives inside them, that match no reference event."""
    if not reference_events:
        return []
    findings: list[GuardrailFinding] = []
    for name, block in blocks.items():
        if polarity.get(name) != {True}:
            continue  # exclusions that never fire are a different question
        if not _matches_any(block, reference_events):
            findings.append(
                GuardrailFinding(
                    code="DEAD_SELECTION",
                    severity="warning",
                    message=f"Selection '{name}' matches no reference event.",
                )
            )
            continue
        dead = dead_branches(block, reference_events)
        if dead:
            findings.append(
                GuardrailFinding(
                    code="DEAD_OR_BRANCH",
                    severity="warning",
                    message=f"In selection '{name}', these alternatives match no reference event: {dead}.",
                )
            )
    return findings
