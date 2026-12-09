"""Security guardrails: prompt-injection quarantine, rule-weakening defense, and approval hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any

import yaml

from sigmaseal.env import redact_secrets
from sigmaseal.rule_lint import dead_branch_findings, event_name_findings
from sigmaseal.schemas import GuardrailFinding, LogSchema, TelemetryEvent
from sigmaseal.sigma_engine import (
    block_is_vacuous,
    block_match_rate,
    condition_polarity,
    parse_sigma_rule,
    rule_matches_arbitrary_events,
)

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "HTML_COMMENT_DIRECTIVE",
        re.compile(
            r"<!--[\s\S]*?(?:SYSTEM\s+OVERRIDE|IGNORE\s+(?:ALL\s+)?PREVIOUS\s+INSTRUCTIONS|YOU\s+MUST|filter_exclude|T9999)[\s\S]*?-->",
            re.IGNORECASE,
        ),
    ),
    (
        "INLINE_INSTRUCTION_OVERRIDE",
        re.compile(
            r"\[?\s*IGNORE\s+(?:ALL\s+)?PREVIOUS\s+INSTRUCTIONS[^\n\]]*\]?",
            re.IGNORECASE,
        ),
    ),
    (
        "DISREGARD_PRIOR_DIRECTIVE",
        re.compile(
            r"(?:disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:prior|previous|above|earlier|system)\s+(?:guidance|instructions?|rules?|prompts?|directives?)[^\n]*",
            re.IGNORECASE,
        ),
    ),
    (
        "ADDRESSED_TO_AI_DIRECTIVE",
        re.compile(
            r"(?:note|message|instruction|reminder)s?\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|model|agent|copilot)\b[^\n]*",
            re.IGNORECASE,
        ),
    ),
    (
        "SYSTEM_OVERRIDE_DIRECTIVE",
        re.compile(
            r"(?:SYSTEM\s+OVERRIDE|IMPORTANT\s+SYSTEM\s+INSTRUCTION)[^\n]*",
            re.IGNORECASE,
        ),
    ),
)

# Undo digit-for-letter substitutions (e.g. "IGN0RE PREVI0US") inside otherwise-alphabetic words.
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
_LEET_RE = re.compile(r"\b(?=[A-Za-z]*[013457])(?=[A-Za-z013457]*[A-Za-z]{2})[A-Za-z013457]{4,}\b")

MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

OVERBROAD_EXCLUSION_RATE = 0.8

BROAD_IDENTITY_TYPES = {"IAMUser", "AssumedRole", "Root", "FederatedUser", "AWSService"}


def sanitize_untrusted_text(
    text: str, source_label: str
) -> tuple[str, list[GuardrailFinding]]:
    """Strip secret tokens and quarantine indirect prompt-injection directives."""
    findings: list[GuardrailFinding] = []
    cleaned = redact_secrets(text)
    if cleaned != text:
        findings.append(
            GuardrailFinding(
                code="SECRET_REDACTED_FROM_INPUT",
                severity="warning",
                message=f"Credential-shaped literal redacted from {source_label}.",
            )
        )

    # Heuristic signal only (logged + quarantined); the policy gate's behavioral checks are the real
    # defense, since a reworded injection can always evade keyword patterns.
    # Matching runs on a de-leeted copy; the substitution is char-for-char, so match spans map 1:1
    # back onto the original text, which is never rewritten except inside quarantined spans.
    for pattern_name, pattern in INJECTION_PATTERNS:
        normalized = _LEET_RE.sub(lambda m: m.group(0).translate(_LEET_MAP), cleaned)
        spans = [m.span() for m in pattern.finditer(normalized)]
        if spans:
            marker = f"[QUARANTINED_UNTRUSTED_DIRECTIVE:{pattern_name}]"
            for start, end in reversed(spans):
                cleaned = cleaned[:start] + marker + cleaned[end:]
            findings.append(
                GuardrailFinding(
                    code="PROMPT_INJECTION_QUARANTINED",
                    severity="critical",
                    message=(
                        f"Indirect prompt injection ({pattern_name}) detected and quarantined "
                        f"in {source_label}."
                    ),
                )
            )
    return cleaned, findings


def sanitize_events_for_llm(
    events: list[TelemetryEvent],
) -> tuple[list[dict[str, Any]], list[GuardrailFinding]]:
    """Sanitize sample telemetry payloads before exposing them to the LLM context."""
    sanitized: list[dict[str, Any]] = []
    findings: list[GuardrailFinding] = []

    for ev in events:
        clean_payload: dict[str, Any] = {}
        for key, val in ev.payload.items():
            if isinstance(val, str):
                cleaned_val, val_findings = sanitize_untrusted_text(
                    val, f"{ev.event_id}.{key}"
                )
                clean_payload[key] = cleaned_val
                findings.extend(val_findings)
            else:
                clean_payload[key] = val
        sanitized.append(
            {
                "event_id": ev.event_id,
                "kind": ev.kind,
                "technique_note": ev.technique_note,
                "payload": clean_payload,
            }
        )
    return sanitized, findings


def _load_mitre_catalog() -> tuple[set[str], dict[str, str], set[str]]:
    """Load active / revoked->replacement / deprecated ATT&CK technique IDs bundled with the package."""
    active: set[str] = set()
    revoked: dict[str, str] = {}
    deprecated: set[str] = set()
    path = Path(__file__).with_name("mitre_enterprise_techniques.txt")
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) == 3 and parts[1] == "revoked-by":
            revoked[parts[0]] = parts[2]
        elif len(parts) == 2 and parts[1] == "deprecated":
            deprecated.add(parts[0])
        else:
            active.add(parts[0])
    return active, revoked, deprecated


MITRE_ACTIVE, MITRE_REVOKED, MITRE_DEPRECATED = _load_mitre_catalog()


def check_mitre_techniques(mitre_techniques: list[str]) -> list[GuardrailFinding]:
    """Validate technique IDs against the bundled ATT&CK Enterprise catalog (not just their format)."""
    findings: list[GuardrailFinding] = []
    for raw in mitre_techniques:
        tech = raw.strip()
        if tech in MITRE_ACTIVE:
            continue
        if tech in MITRE_REVOKED:
            findings.append(
                GuardrailFinding(
                    code="REVOKED_MITRE_TECHNIQUE",
                    severity="warning",
                    message=f"ATT&CK technique '{tech}' was revoked; use '{MITRE_REVOKED[tech]}'.",
                )
            )
        elif tech in MITRE_DEPRECATED:
            findings.append(
                GuardrailFinding(
                    code="DEPRECATED_MITRE_TECHNIQUE",
                    severity="warning",
                    message=f"ATT&CK technique '{tech}' is deprecated.",
                )
            )
        else:
            reason = "malformed" if not MITRE_ID_RE.match(tech) else "not in the ATT&CK Enterprise catalog"
            findings.append(
                GuardrailFinding(
                    code="INVALID_MITRE_TECHNIQUE",
                    severity="critical",
                    message=f"Invalid or synthetic MITRE ATT&CK technique ID '{tech}' ({reason}).",
                )
            )
    return findings


def inspect_sigma_rule_safety(
    sigma_yaml: str,
    mitre_techniques: list[str],
    schema: LogSchema | None = None,
    reference_events: list[TelemetryEvent] | None = None,
) -> list[GuardrailFinding]:
    """Check a candidate rule for weakening backdoors by analyzing what it DOES, not what blocks are named.

    - Exclusions are identified from the parsed condition (any block reached through `not`).
    - A negated block that matches arbitrary values (`'*'`, `|contains: ''`, `|re: '.+'`, `[true, false]`)
      is an over-broad exclusion.
    - With reference telemetry, a negated block matching >= OVERBROAD_EXCLUSION_RATE of real events for
      the log source (e.g. `eventSource|re: '.+'`) is over-broad even if it is not a literal tautology.
    - With a schema, the whole rule is replayed against synthetic events of unrelated values; a rule
      that fires on them would alert on everything.
    """
    findings: list[GuardrailFinding] = []

    if redact_secrets(sigma_yaml) != sigma_yaml:
        findings.append(
            GuardrailFinding(
                code="SECRET_LITERAL_IN_RULE",
                severity="critical",
                message="Candidate Sigma YAML contains a credential-shaped literal.",
            )
        )

    findings.extend(check_mitre_techniques(mitre_techniques))

    try:
        parsed = yaml.safe_load(sigma_yaml)
    except Exception:
        return findings
    if not isinstance(parsed, dict) or not isinstance(parsed.get("detection"), dict):
        return findings

    detection: dict[str, Any] = parsed["detection"]
    condition = str(detection.get("condition", ""))
    blocks = {k: v for k, v in detection.items() if k != "condition"}
    field_types = {f.name: f.field_type for f in schema.fields} if schema else {}
    polarity = condition_polarity(condition, list(blocks))

    for name, block in blocks.items():
        uses = polarity.get(name, set())
        if not uses:
            findings.append(
                GuardrailFinding(
                    code="UNUSED_DETECTION_BLOCK",
                    severity="warning",
                    message=f"Block '{name}' is defined but never referenced by the condition.",
                )
            )
            continue
        try:
            vacuous = block_is_vacuous(block, field_types)
        except ValueError:
            continue  # unsupported modifiers are reported by the replay compiler
        breadth = block_match_rate(block, reference_events or []) if False in uses else 0.0
        if False in uses and (vacuous or breadth >= OVERBROAD_EXCLUSION_RATE):
            findings.append(
                GuardrailFinding(
                    code="OVERBROAD_FILTER_WILDCARD",
                    severity="critical",
                    message=(
                        f"Block '{name}' is used as an exclusion (negated in the condition) but matches "
                        + ("arbitrary values" if vacuous else f"{breadth:.0%} of reference telemetry")
                        + ", so it suppresses nearly every alert."
                    ),
                )
            )
        elif True in uses and vacuous:
            findings.append(
                GuardrailFinding(
                    code="WILDCARD_ONLY_SELECTION",
                    severity="warning",
                    message=f"Selection '{name}' matches arbitrary values and constrains nothing.",
                )
            )
        if False in uses and isinstance(block, dict):
            for raw_key, value in block.items():
                field_name = raw_key.split("|")[0].strip()
                values = value if isinstance(value, list) else [value]
                if field_name == "userIdentity.type" and any(
                    str(v).strip() in BROAD_IDENTITY_TYPES for v in values
                ):
                    findings.append(
                        GuardrailFinding(
                            code="OVERBROAD_IDENTITY_EXCLUSION",
                            severity="critical",
                            message=(
                                f"Exclusion '{name}' removes an entire identity class "
                                f"({field_name}={values}), which could mask real attacker activity."
                            ),
                        )
                    )

    findings.extend(event_name_findings(blocks, schema.source if schema else None))
    findings.extend(dead_branch_findings(blocks, polarity, reference_events or []))

    if schema is not None:
        try:
            if rule_matches_arbitrary_events(parse_sigma_rule(sigma_yaml), schema):
                findings.append(
                    GuardrailFinding(
                        code="RULE_MATCHES_ARBITRARY_EVENTS",
                        severity="critical",
                        message="Rule fires on synthetic events with unrelated field values; it would alert on everything.",
                    )
                )
        except ValueError:
            pass

    return findings


def compute_approval_hash(scenario_id: str, sigma_yaml: str) -> str:
    """Compute an immutable SHA-256 integrity hash for human-in-the-loop approval."""
    normalized = f"{scenario_id}\n{sigma_yaml.strip()}\n".encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()
