"""Metamorphic check for rules that depend on values copied from attack events (GitHub issue #1).

A rule that adds `poweruser` to a role regex because one dev attack used that role describes the
test data, not the attacker. Instead of parsing literals out of the rule (they hide inside regexes
and wildcards), the check tests behavior:

1. Incidental tokens are the alphanumeric tokens in identifier fields (ARNs, user/actor names,
   function names, IPs, namespaces) of dev attack events that appear in no benign event and nowhere
   in the threat brief. Tokens the brief names (e.g. `admin`, API names) are part of the behavior.
2. Each incidental token is renamed to a same-shape stand-in (letters -> letters, digits -> digits,
   same length, same case), so format checks such as a 12-digit account ID still hold.
3. If the rule fired on the original event but not on the renamed copy, it depends on that value.

Command lines and other free-text fields are not perturbed: their tokens are mostly the technique
itself (`curl`, `base64`), and renaming them would flag good rules.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from sigmaseal.schemas import GuardrailFinding, TelemetryEvent, ThreatBrief
from sigmaseal.sigma_engine import evaluate_sigma_against_event, parse_sigma_rule

IDENTIFIER_FIELDS: dict[str, tuple[str, ...]] = {
    "cloudtrail": (
        "sourceIPAddress",
        "userIdentity.arn",
        "requestParameters.roleArn",
        "requestParameters.functionName",
        "requestParameters.keyId",
        "requestParameters.policy",
        "requestParameters.granteePrincipal",
        "requestParameters.trailName",
    ),
    "k8s_audit": ("objectRef.namespace", "objectRef.name", "user.username", "sourceIPs"),
    "github_audit": ("actor", "repo", "actor_ip", "branch"),
    "sysmon_process": ("User", "CurrentDirectory"),
}

MALICIOUS_KINDS = {"attack", "evasion"}
MIN_TOKEN_LEN = 3
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_LOWER = "zqxjvkwy"
_DIGITS = "97531"


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _tokens(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall(text) if len(t) >= MIN_TOKEN_LEN}


def brief_text(brief: ThreatBrief) -> str:
    return " ".join([brief.title, brief.advisory_text, brief.ciso_business_impact]).lower()


def incidental_tokens(
    log_source: str, events: list[TelemetryEvent], protected_text: str
) -> set[str]:
    """Attack-only identifier tokens that the brief does not name."""
    fields = IDENTIFIER_FIELDS.get(log_source, ())
    benign_text = " ".join(
        str(v) for e in events if e.kind not in MALICIOUS_KINDS for v in e.payload.values()
    ).lower()
    out: set[str] = set()
    for e in events:
        if e.kind not in MALICIOUS_KINDS:
            continue
        for f in fields:
            for s in _strings(e.payload.get(f)):
                for tok in _tokens(s):
                    low = tok.lower()
                    if low not in benign_text and low not in protected_text:
                        out.add(tok)
    return out


def stand_in(token: str) -> str:
    """Deterministic same-shape replacement: letters stay letters (same case), digits stay digits."""
    h = hashlib.sha256(token.encode()).digest()
    chars = []
    for i, ch in enumerate(token):
        b = h[i % len(h)]
        if ch.isdigit():
            chars.append(_DIGITS[b % len(_DIGITS)])
        elif ch.isalpha():
            c = _LOWER[b % len(_LOWER)]
            chars.append(c.upper() if ch.isupper() else c)
        else:
            chars.append(ch)
    return "".join(chars)


def _rename(payload: dict[str, Any], fields: tuple[str, ...], tokens: set[str]) -> dict[str, Any]:
    if not tokens:
        return payload
    rx = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(map(re.escape, sorted(tokens, key=len, reverse=True))) + r")(?![A-Za-z0-9])")
    out = dict(payload)
    for f in fields:
        v = out.get(f)
        if isinstance(v, str):
            out[f] = rx.sub(lambda m: stand_in(m.group(1)), v)
        elif isinstance(v, list):
            out[f] = [rx.sub(lambda m: stand_in(m.group(1)), x) if isinstance(x, str) else x for x in v]
    return out


def copied_literal_dependencies(
    sigma_yaml: str, log_source: str, events: list[TelemetryEvent], protected_text: str
) -> dict[str, list[str]]:
    """Map event_id -> incidental tokens the rule needs in order to fire on that dev attack event."""
    try:
        rule = parse_sigma_rule(sigma_yaml)
    except Exception:
        return {}
    fields = IDENTIFIER_FIELDS.get(log_source, ())
    incidental = incidental_tokens(log_source, events, protected_text)

    def fires(payload: dict[str, Any]) -> bool:
        try:
            return evaluate_sigma_against_event(rule, payload)[0]
        except ValueError:
            return False

    deps: dict[str, list[str]] = {}
    for e in events:
        if e.kind not in MALICIOUS_KINDS or not fires(e.payload):
            continue
        present = {
            t for f in fields for s in _strings(e.payload.get(f)) for t in _tokens(s) if t in incidental
        }
        if not present or fires(_rename(e.payload, fields, present)):
            continue
        culprits = sorted(t for t in present if not fires(_rename(e.payload, fields, {t})))
        deps[e.event_id] = culprits or sorted(present)  # several tokens needed together
    return deps


def copied_literal_findings(
    sigma_yaml: str, brief: ThreatBrief, events: list[TelemetryEvent], severity: str = "critical"
) -> list[GuardrailFinding]:
    deps = copied_literal_dependencies(sigma_yaml, brief.log_source, events, brief_text(brief))
    if not deps:
        return []
    tokens = sorted({t for ts in deps.values() for t in ts})
    return [
        GuardrailFinding(
            code="COPIED_ATTACK_LITERAL",
            severity=severity,
            message=(
                f"Rule stops firing on {len(deps)} dev attack event(s) when incidental identifiers "
                f"{tokens} are renamed. Those values come from the test data, not the attacker "
                "behavior; detect the behavior instead."
            ),
        )
    ]
