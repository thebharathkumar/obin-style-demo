"""Declarative policy guardrails for the credit agent.

Policy is defined in YAML (see policies/default.yaml). Every tool call the
agent makes is run through `Policy.check(...)` before execution, and the
returned `Decision` is recorded in the audit log alongside the call itself.

Why declarative YAML instead of code-defined guardrails:

- Inspectable by non-engineers (compliance, risk).
- Diffable in code review separately from agent reasoning.
- Replayable: a denied call from yesterday should still be denied today
  unless the policy itself changed, and that change is its own commit.

The cost is expressivity. Anything more complex than the rules below should
either extend this module or be lifted to code with explicit review hooks.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    rule: str

    def to_dict(self) -> dict:
        return {"allow": self.allow, "reason": self.reason, "rule": self.rule}


class Policy:
    def __init__(self, config: dict[str, Any]):
        self._cfg = config
        self._agents: dict[str, dict] = {
            a["id"]: a for a in config.get("agents", [])
        }

    @classmethod
    def from_yaml(cls, path: str | Path) -> "Policy":
        with open(path) as f:
            return cls(yaml.safe_load(f))

    def agent_config(self, agent_id: str) -> dict | None:
        return self._agents.get(agent_id)

    def check(
        self,
        agent_id: str,
        tool: str,
        params: dict | None = None,
        run_context: dict | None = None,
    ) -> Decision:
        params = params or {}
        run_context = run_context or {}

        agent = self._agents.get(agent_id)
        if agent is None:
            return Decision(False, f"unknown agent '{agent_id}'", "agent.unknown")

        allowed_tools = set(agent.get("allowed_tools", []))
        if tool not in allowed_tools:
            return Decision(
                False,
                f"agent '{agent_id}' is not authorized to call tool '{tool}'",
                "tool.not_allowed",
            )

        scope = agent.get("scope", {}) or {}

        # The customer assigned to this run cannot be silently swapped mid-run.
        scoped_customer = run_context.get("customer_id")
        cust = params.get("customer_id")
        if cust is not None and scoped_customer is not None and cust != scoped_customer:
            return Decision(
                False,
                (
                    f"customer_id '{cust}' is outside this run's scope "
                    f"(assigned: '{scoped_customer}')"
                ),
                "scope.customer_id",
            )

        # Decision-amount cap: an agent cannot authorize more than its scope allows.
        max_amount = scope.get("max_decision_amount")
        amount = params.get("amount")
        if amount is not None and max_amount is not None and amount > max_amount:
            return Decision(
                False,
                (
                    f"amount ${amount:,.0f} exceeds agent's max "
                    f"${max_amount:,.0f}"
                ),
                "scope.amount",
            )

        # Per-tool gating: e.g., bank-statement pulls only on larger applications.
        tool_rules = (scope.get("tool_rules") or {}).get(tool, {}) or {}
        min_required = tool_rules.get("requires_amount_above")
        if min_required is not None:
            ctx_amount = params.get("application_amount") or amount
            if ctx_amount is None or ctx_amount < min_required:
                return Decision(
                    False,
                    (
                        f"tool '{tool}' is gated to applications above "
                        f"${min_required:,.0f}"
                    ),
                    f"tool_rules.{tool}.requires_amount_above",
                )

        return Decision(True, "allowed by policy", "default.allow")
