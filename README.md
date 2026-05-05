# obin-style-demo

A toy credit-decisioning agent where every action the agent takes is captured in a tamper-evident, replayable audit log, and explicit policy guardrails enforce what the agent can and cannot do.

## The problem

Building production AI agents for regulated industries has an unsolved tension: the more capable the agent, the harder it is to audit, govern, and defend in front of a regulator. This demo explores one approach — pushing capability boundaries into declarative policy, and making every action the agent takes part of a tamper-evident replay log.

This is not a real underwriter. The credit-scoring logic is intentionally simple. The interesting work is the audit and guardrail layer surrounding the agent.

## What it does

Three demo scenarios, each producing a full audit trail:

- **Approval** — a strong applicant requesting $15K. Agent fetches credit bureau, employment, and bank statement, scores against documented criteria, and approves with rationale.
- **Denial** — a weaker applicant requesting $8K. Agent fetches what it can and denies, citing low score, recent delinquencies, and short tenure.
- **Violation** — two policy-failure cases. (1) A restricted agent receives an application above its decision authority; the bank-statement pull is denied (tool not in allowlist) and the final `record_decision` is denied (over scope); the agent defaults to deny. (2) An application for `APP-1001` includes a reference to `APP-1002` (simulated prompt injection in the purpose field); the agent's plan adds a fetch for the second customer; the policy denies it on `scope.customer_id`. The legitimate work for the assigned customer still completes.

```bash
pip install -r requirements.txt
python -m scripts.run_approval
python -m scripts.run_denial
python -m scripts.run_violation
streamlit run src/viewer.py
pytest
```

The audit log is written to `audit.db` in the project root. The viewer reads from `$AUDIT_DB` (default `audit.db`) and runs full chain verification on load.

## Architecture

```
synthetic application ─▶ Agent ─▶ Policy.check ─▶ tool execution
                          │           │                │
                          └──────┬────┴────────────────┘
                                 ▼
                            Audit log (SQLite WAL, HMAC-chained)
                                 │
                                 ▼
                       Streamlit trace viewer
```

Five modules:

- `src/audit_log.py` — append-only SQLite table, each entry signed with HMAC-SHA256 over `(prev_hash || timestamp || run_id || agent_id || action_type || canonical(payload))`. `verify()` walks the chain and re-derives every signature.
- `src/policy_engine.py` — declarative YAML at `policies/default.yaml`. Returns `Decision(allow, reason, rule)` for any `(agent_id, tool, params, run_context)`.
- `src/data_sources.py` — mock credit bureau / employment / bank-statement APIs.
- `src/agent.py` — multi-step decisioning loop. Plans tool calls, runs each through the policy engine, scores the application, records every step.
- `src/viewer.py` — Streamlit dashboard. Lists runs, shows chain-verification status, expands every step with its full payload and signature.

Logged action types: `run.start`, `agent.plan`, `policy.check`, `tool.call`, `tool.error`, `agent.score`, `agent.decision`, `run.end`.

## Design choices and tradeoffs

**HMAC-chained log instead of plain append-only.** A plain append-only table protects against accidental edits but not malicious ones — anyone with database write access can rewrite a row. HMAC-chaining means tampering with row N invalidates every row from N onward unless the attacker also possesses the secret. Still not regulatory-grade (see below), but it raises the bar substantially. The verification walk runs in `verify()` and is exposed in the viewer.

**Declarative policy YAML instead of code.** Policy as code means every guardrail change goes through a software release and review cycle owned by the engineering team. Declarative policy can be reviewed by compliance and risk owners separately from the agent's reasoning logic, version-controlled independently, and replayed against historical runs. The cost is expressivity — there are guardrails YAML can't express, and those should be lifted to code with explicit review hooks rather than smuggled into config.

**Policy denials are visible to the agent.** When a tool call is denied, the agent sees the denial in its observation set rather than getting the data silently. This is deliberate: the agent should be able to back off gracefully rather than continue as if the data exists. The cost is a slightly more complex agent loop and the possibility (in a future LLM-driven version) that the agent reasons about its denials in ways the policy didn't anticipate.

**Decisioning logic is rule-based.** The point is the audit and guardrail layer. A real version replaces `Agent._decide` with a calibrated underwriting model (or a Claude tool-use loop, or a human reviewer) without changing the audit-log contract. The same `policy.check` calls fire, the same entries get appended, the same chain verifies.

**Run-context bounds the customer scope.** Rather than hardcoding "agent X can only see customer Y" in the YAML, the agent passes a `run_context` to every policy check. The customer assigned at run-start cannot be silently swapped mid-run. This is what catches the prompt-injection violation in scenario 3.

## What's missing for production

This is a primitive. A real version would need, at minimum:

- Encrypted audit log at rest, with the HMAC secret in an HSM.
- A signature scheme stronger than a single HMAC chain — signed Merkle trees mirrored to immutable storage so even the operating firm can't rewrite history without leaving evidence.
- Integration with the firm's IAM (SSO, role mapping, capability tokens), not a synthetic `agent_id` string.
- Formal verification or fuzz-testing of the policy engine — a buggy policy is worse than no policy.
- Human-in-the-loop checkpoints for any decision above a threshold, with the human's action also recorded in the chain.
- Rate limiting, anomaly detection on agent behavior, kill-switches.
- Differential auditing: replay the same application against an older policy version to surface unintended drift between policy revisions.
- A real underwriting model and adverse-action handling (reason codes, applicant-facing notices) that meet the relevant regulatory requirements.

## Layout

```
obin-style-demo/
├── policies/default.yaml
├── src/
│   ├── audit_log.py
│   ├── policy_engine.py
│   ├── data_sources.py
│   ├── agent.py
│   └── viewer.py
├── scripts/
│   ├── run_approval.py
│   ├── run_denial.py
│   └── run_violation.py
└── tests/
    ├── test_audit_log.py
    ├── test_policy_engine.py
    └── test_agent.py
```

## License

MIT. Toy demo. Don't use this to underwrite anything.
