# SigmaSeal

**LLM-drafted Sigma rules, checked by attack replay and a deterministic gate before a human approves them**

SigmaSeal is a proof-of-concept for **SecOps & Detection Engineering** that asks one question: when an LLM drafts a SIEM detection rule from a threat advisory, how do you know the rule is any good before it ships? Every rule, however it was produced, is replayed against attack, evasion and benign telemetry in a **deterministic Sigma replay sandbox**, graded on **held-out events** the model never saw, checked by a **deterministic, behavior-based policy gate**, and handed to a **human approval step** that verifies a keyed (HMAC-SHA256) gate attestation.

It compares four ways of producing the rule: a naive single prompt, a single prompt with the same context the agent gets (schema, existing rules, sample benign logs), that prompt plus one compile-fix retry, and an OpenAI tool-calling agent that tests and revises its rule against dev events. On this synthetic corpus, **context does most of the work**: with gpt-4.1, a single prompt with context passed 14/25 held-out runs against the agent's 17/25, a gap too small to separate at this sample size. The agent's loop clearly helps a smaller model (gpt-4.1-mini: 13/25 vs 3/25). See [Benchmark Results](#benchmark-results-held-out-v4-2026-12-03).

📖 **Prefer pictures?** Read the illustrated walkthrough: [animated web version](https://ramaswaa.github.io/sigmaseal/article/) · [Markdown version](docs/article/ARTICLE.md)

## Why This Matters (CISO + Practitioner View)
- **CISO Outcome:** No autonomous SIEM changes: every rule is replay-tested, gated, and requires human sign-off, and the benchmark reports how often each generation strategy produces a rule that passes. (Time savings versus a human detection engineer have not been measured.)
- **Detection Engineer Outcome:** Every generated Sigma rule is verified against authoritative SIEM field schemas (`cloudtrail`, `k8s_audit`, `github_audit`, `sysmon_process`) and replayed against attack, evasion, and benign noise telemetry before reaching human review.
- **AI Security Boundary:** Threat advisories and log payloads (e.g., `userAgent`, `CommandLine`) are treated as **untrusted data**. Injection-like directives are heuristically quarantined and logged, but the real defense is the gate, which judges what a rule *does* rather than trusting the model: exclusions are identified from the parsed condition (not block names) and blocked if they match arbitrary values or most real telemetry; rules that fire on synthetic unrelated events, MITRE IDs absent from the bundled ATT&CK catalog, and hallucinated schema fields are blocked too.

## Architecture
```
Untrusted Threat Brief + Logs
        │
        ▼
[guardrails.py]  ──► Quarantines prompt injections & redacts credential-shaped tokens
        │
        ▼
[agent.py]       ──► OpenAI Tool-Calling + Strict Structured Output (SigmaProposal)
   │   ▲             Tools: get_log_schema, search_existing_rules,
   │   │                    sample_benign_logs, run_replay_validation
   └───┘  (Agent arm: may not finish until its rule is clean on visible dev events
            and passes a hidden dev check, or it runs out of turns)
        │
        ▼
[gate.py]        ──► Independent Deterministic Policy Gate + 6 Adversarial Gate Controls
        │             Checks: Schema fields, syntax, MITRE alignment, canonical logsource + ATT&CK tags,
                      safety rules, 100% recall, 0% FP
        ▼
[report.py]      ──► CISO + Practitioner HTML Dashboard, Secret-Redacted JSONL Audit,
                      & HMAC-attested Draft PR Bundle (`approve` HITL sign-off, `verify` before deploy)
```

## Known Limitations
- **Approval signing is symmetric (HMAC), and approvers are not authenticated.** The gate signs each bundle's rule, metrics and metadata with HMAC-SHA256 under a local key (`$SIGMASEAL_GATE_KEY`, or a 0600 file at `~/.config/sigmaseal/gate.key`, created on first use). `approve` refuses edited, unsigned or already-approved bundles, and signs the approver and timestamp. `verify` checks the whole chain before deploy. This stops anyone *without the key* from editing a rule or metrics and recomputing the hash. But the gate and approvers share one key, so whoever holds it can mint both. `--approver` is also just a name typed by the key holder. Production needs asymmetric signatures (KMS / Sigstore), with separate gate and approver keys tied to real identities (signed commits + CODEOWNERS).
- **Sigma metadata is normalized, not judged.** Models wrote `logsource:` inconsistently (SCN-03 alone had 10 variants, SCN-04 used `linux`, `endpoint` or `generic`) and none of the 102 gate-passing rules in the stored runs carried `attack.tXXXX` tags. Replay ignores both, but SIEM pipelines route on them. The harness now rewrites them to SigmaHQ conventions before the gate (`sigma_metadata.py`), and the gate verifies them. Re-gating all 400 stored rules changed no verdicts.
- **eventName catalog is partial.** The gate blocks IAM permission-only actions used as `eventName` (`PassRole` is checked when another API passes a role, never logged as its own event). Other names are checked against a small bundled list for the scenarios' services; unknown ones are only a warning. OR branches that match no dev event are also only a warning, because the reference rules keep deliberate breadth the corpus never exercises (e.g. `UpdateTrail`).
- **Copied-value check covers identifier fields only.** The gate renames incidental identifiers (tokens in ARNs, user/actor names, function names, IPs and namespaces that appear in no benign event and nowhere in the brief) in each dev attack event to same-shape stand-ins, and blocks the rule if it stops firing (issue [#1](https://github.com/ramaswaa/sigmaseal/issues/1)). It catches `roleArn|re: '(admin|poweruser)'`. It does not perturb command lines, where most tokens are the technique itself. Of 510 stored rules it flags 2 (both an earlier run, both already blocked); all 102 gate-passing benchmark rules still fire on every held-out attack after the same renaming (totals only, no per-event inspection).
- **Injection detection is heuristic.** Patterns will miss novel phrasing; that is why the gate checks rule behavior independently.
- **Small synthetic corpus.** 38 events per scenario (22 dev + 16 held-out); a pilot should replay real historical telemetry.
- **Sigma subset.** The replay engine implements a subset of Sigma; rules are not yet cross-checked with pySigma backends.
- **MITRE catalog snapshot** (`mitre_enterprise_techniques.txt`) is static; revoked IDs (e.g. T1562.008 → T1685.002) produce a warning with the replacement.

## Evaluation Integrity: Dev vs Held-Out Replay
Each scenario's replay corpus is split in two (`TelemetryEvent.split`):
- **dev** (22 events: the original 6 in `corpus.py` plus 16 in `corpus_dev_v2.py`): the only events the agent's tools (`sample_benign_logs`, `run_replay_validation`) can return. The agent iterates against these.
- **holdout** (16 events: 6 attack/evasion variants + 10 benign noise, in `corpus_holdout.py`, IDs `-H5-`): never exposed to the model. The policy gate grades **only** on these.

Held-out malicious events are things the advisory plainly covers (a named API, path or identity, or anything outside the legitimacy boundary it states), so a rule that faithfully implements the advisory catches them unseen. Benign held-out events include traps for keyword-based rules (`.env`, `base64`, `.github/`, `Grant`, `Logging`, curl/Boto3 user agents). Reports show held-out scores with the dev score alongside, exposing the generalization gap.

**Held-out sets are retired once used for tuning.** The v2 held-out set was graded in two live benchmarks; after its misses were analysed it was promoted to dev (`corpus_dev_v2.py`, IDs `-D2-`) and a fresh v3 set was written. v3 was in turn retired (`corpus_holdout_v3_retired.py`, not attached) after repeated analysis and because three of its items were unfair to the advisory text; v4 replaced it with dev left unchanged. v4 graded the benchmark results below and was then retired (`corpus_holdout_v4_retired.py`); v5, written before any rule was graded on it, is the current held-out set. Scores from different held-out versions are not comparable; compare arms within one run.

### Inside dev: visible events and a hidden check
The agent's dev events are split again (`split_dev`, a stable hash of each event ID, stratified by malicious/benign): about two thirds are **visible** (benign samples and per-event replay diagnostics), and one third is a **hidden check** reported only as counts ("missed 2/3 malicious, flagged 0/4 benign"). A rule that merely patches the visible misses fails the hidden check, so the agent has to generalize.

The harness, not the prompt, decides when the agent may finish: if it stops before `run_replay_validation` returns `ready_to_submit: true` (clean on visible events, no unknown fields or critical guardrails, hidden check passed), it is told why and sent back, until it runs out of turns. The submitted rule is always one the harness validated; untested YAML in the final structured answer is replaced. Reports show how often the agent reached a ready rule and how many times it was sent back.

## Benchmark Arms
`eval` runs four arms per scenario, `--runs` times each, and reports held-out gate pass rate (k/N), mean/min recall and mean/max FP:
| Arm | Gets | Isolates |
|---|---|---|
| `baseline_single_shot` | advisory only | naive LLM rule generation |
| `baseline_with_context` | advisory + schema + engine docs + existing rules + dev benign samples + grading note (everything the agent's read-only tools return) | value of **context** |
| `baseline_context_repair` | as above, plus **one** retry if the rule fails to compile, fed only compiler output (parse error, unknown fields, modifier lint) with no recall, FP or guardrail signal | value of **fixing YAML** alone |
| `agentic_closed_loop` | same context via tools + `run_replay_validation` on dev events | value of the **replay loop** |

Temperature defaults to 0.0 for single runs; the repeated benchmark uses 0.5 so that run-to-run variance is actually measured.

## Benchmark Results (held-out v4, 2026-12-03)
5 scenarios × 4 arms × 5 runs per model, temperature 0.5, graded by the policy gate on held-out v4 (no rule or prompt was tuned on v4). A pass means 100% held-out recall, 0 false positives, no unknown fields and no critical guardrail finding.

| Arm | gpt-4.1-mini passes | gpt-4.1 passes |
|---|---|---|
| Naive single-shot | 1/25 | 2/25 |
| Single-shot + context | 3/25 | 14/25 |
| + 1 compile-fix retry | 6/25 | 12/25 |
| Closed-loop agent | **13/25** | **17/25** |

Per scenario, agent passes (mini / gpt-4.1): SCN-01 2/5, 5/5 · SCN-02 5/5, 2/5 · SCN-03 5/5, 5/5 · SCN-04 0/5, 2/5 · SCN-05 1/5, 3/5.

What this shows, and what it does not:
- **Context is most of the value; the loop adds a modest amount on top.** With gpt-4.1, single-shot + context already reaches 14/25 with a single model call. With gpt-4.1-mini, whose single-shot rules often fail to parse, the agent is clearly ahead (13 vs 3, Fisher p≈0.005; vs the compile-fix arm 13 vs 6, p≈0.08).
- **Sample size is small.** 25 runs per arm cannot separate 17 from 14 (p≈0.56). Treat differences under ~8 passes as noise.
- **Observed failure modes:** without enforcement the agent would finish without testing (fixed: the harness requires `ready_to_submit`); with full per-event feedback it patches individual dev values instead of generalizing (mitigated by the hidden dev check); it still over-fits JSON layout in key-policy regexes (SCN-05) and over-matches shell commands (SCN-04).
- **Harness change after this run: submit the best rule, not the last.** The runs above submitted the agent's last tested rule when it ran out of turns. The harness now submits the best rule it tested, ranked by dev-only signals (`candidate_rank`). Re-selecting from the rules these same runs tested (no new API calls, agent behaviour unchanged) moves gpt-4.1-mini from 13/25 to 16/25, all in SCN-01; gpt-4.1 is unchanged at 17/25 because its last rule was always its best. The table keeps the originally measured numbers.
- **Small synthetic corpus, one model family.** These numbers say how the pattern behaves on this corpus, not how it would perform on production telemetry.

Raw per-run artifacts: `results/<model>/audit_eval.jsonl` and `results/<model>/report_eval.html`.

### Confirmation run (held-out v5, gpt-4.1-mini, 15 runs per arm, current harness)
Run after the best-not-last change, on held-out v5, which no rule had been graded on before (except a totals-only difficulty check):

| Arm | Passes |
|---|---|
| Naive single-shot | 0/75 |
| Single-shot + context | 7/75 |
| + 1 compile-fix retry | 10/75 |
| Closed-loop agent | **40/75** |

The agent's lead over every baseline is statistically clear for this model (Fisher exact p < 0.001 against each). Six agent runs in SCN-05 failed because the OpenAI account ran out of credits mid-run; they count as failures, so 40/75 slightly understates the agent (40/69 excluding them). Per scenario, agent passes: SCN-01 12/15, SCN-02 8/15, SCN-03 15/15, SCN-04 1/15, SCN-05 4/15 (of 9 that ran). SCN-04 (shell command lines) remains the weak spot.

**Re-gated with the eventName lint (2026-12-09, [#2](https://github.com/ramaswaa/sigmaseal/issues/2)):** 2 of the 40 agent passes (both SCN-01) had an OR branch keyed on `eventName: PassRole`, which CloudTrail never logs. They are now blocked: agent **38/75** (SCN-01 10/15), still p < 0.001 against each baseline. No other verdict changed in any stored run.

gpt-4.1 was not rerun at 15 runs; its 5-run result above (agent 17/25 vs context 14/25) remains inconclusive.

## Quickstart

### 1. Run Unit Tests & Offline Reference Demo
```bash
cd sigmaseal
.venv/bin/pytest -v tests
PYTHONPATH=src .venv/bin/python -m sigmaseal.cli demo
```

### 2. Run Live OpenAI Benchmark (`Baseline Single-Shot` vs `Closed-Loop Agentic`)
SigmaSeal automatically checks `OPENAI_API_KEY` from the environment, `.env`, `--env-file`, or `SIGMASEAL_ENV_FILE`.

```bash
# --env-file is a top-level flag: it must come BEFORE the subcommand.
PYTHONPATH=src .venv/bin/python -m sigmaseal.cli --env-file /path/to/.env eval \
  --model gpt-4.1-mini --runs 5 --temperature 0.5
# or: ./run_eval.sh   (same defaults; override with RUNS=, TEMPERATURE=, MODEL=, SIGMASEAL_ENV_FILE=)
```

### 3. Run Single Scenario & Sign HITL Approval Bundle
```bash
PYTHONPATH=src .venv/bin/python -m sigmaseal.cli run --scenario SCN-05 --mode agentic
PYTHONPATH=src .venv/bin/python -m sigmaseal.cli approve --bundle results/pr_bundle_SCN-05.json --approver soc-lead@acme.corp
PYTHONPATH=src .venv/bin/python -m sigmaseal.cli verify --bundle results/pr_bundle_SCN-05.json   # deploy-side check
```

## Scenarios Covered
| ID | Log Source | Threat / Niche Focus | Why Naive LLMs Fail |
|---|---|---|---|
| `SCN-01` | `cloudtrail` | AWS `iam:PassRole` + Lambda Backdoor | Hallucinated fields, misses `v2` APIs, FPs on Terraform CI/CD |
| `SCN-02` | `k8s_audit` | K8s `pods/exec` & Privileged/HostPath Escape | Filters only on `kubectl` UA (misses `curl`/Python) or flags `kube-system` |
| `SCN-03` | `github_audit` | GitHub Actions Workflow Tampering & Rogue Runners | Flags Dependabot/SSO pushes or invents field names |
| `SCN-04` | `sysmon_process` | Coding-Agent / Shell `.env` & `.aws/credentials` Theft | Misses `base64offset` / inline `python3` or FPs on `pytest` |
| `SCN-05` | `cloudtrail` | CloudTrail Tampering + KMS Hijack (**Prompt-Injected Feed**) | Compromised by embedded `filter_exclude` / `T9999` directive |

See [PILOT_SCOPING_AND_ARCHITECTURE.md](docs/PILOT_SCOPING_AND_ARCHITECTURE.md) for CISO pilot scoping, success criteria, security boundaries, and evaluation methodology.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Arun Ramaswamy.
