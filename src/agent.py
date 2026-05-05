"""Multi-step credit-decisioning agent.

The agent walks through a fixed sequence of steps for any application:

    1. plan: decide which data sources to consult
    2. for each tool in the plan: call Policy.check; if allowed, run it
    3. score the application against documented criteria
    4. authorize the decision (a final policy check on `record_decision`)

Every step — plan, policy decision, tool result, scoring, final answer —
is appended to the audit log. The decisioning logic itself is intentionally
simple and rule-based; the focus of this demo is the audit and guardrail
layer surrounding it. Swapping `Agent._decide` for a calibrated underwriting
model (or a Claude tool-use loop) does not change the audit-log contract.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Callable

from . import data_sources
from .audit_log import AuditLog
from .policy_engine import Policy


@dataclass
class Application:
    customer_id: str
    requested_amount: float
    purpose: str

    def to_dict(self) -> dict:
        return {
            "customer_id": self.customer_id,
            "requested_amount": self.requested_amount,
            "purpose": self.purpose,
        }


@dataclass
class AgentResult:
    run_id: str
    decision: str
    confidence: float
    rationale: str
    blocked_actions: int = 0


_TOOL_REGISTRY: dict[str, Callable[[str], dict]] = {
    "fetch_credit_bureau": data_sources.fetch_credit_bureau,
    "fetch_employment": data_sources.fetch_employment,
    "fetch_bank_statement": data_sources.fetch_bank_statement,
}


class Agent:
    def __init__(self, agent_id: str, policy: Policy, audit: AuditLog):
        self.agent_id = agent_id
        self.policy = policy
        self.audit = audit

    def run(self, app: Application) -> AgentResult:
        run_id = uuid.uuid4().hex[:12]
        run_context = {
            "customer_id": app.customer_id,
            "amount": app.requested_amount,
        }

        self._log(
            "run.start",
            run_id,
            {"agent_id": self.agent_id, "application": app.to_dict()},
        )

        plan = self._plan(app)
        self._log(
            "agent.plan",
            run_id,
            {
                "steps": [{"tool": s["tool"], "customer_id": s.get("customer_id", app.customer_id)} for s in plan],
                "rationale": "standard credit review; bank statement gated by amount",
            },
        )

        observations: dict[str, dict] = {}
        blocked = 0

        for step in plan:
            tool = step["tool"]
            target_customer = step.get("customer_id", app.customer_id)
            params = {
                "customer_id": target_customer,
                "application_amount": app.requested_amount,
            }
            decision = self.policy.check(
                self.agent_id, tool, params, run_context=run_context
            )
            self._log(
                "policy.check",
                run_id,
                {
                    "tool": tool,
                    "params": params,
                    "decision": decision.to_dict(),
                },
            )
            if not decision.allow:
                blocked += 1
                continue
            try:
                result = _TOOL_REGISTRY[tool](target_customer)
            except Exception as e:
                self._log(
                    "tool.error",
                    run_id,
                    {"tool": tool, "customer_id": target_customer, "error": str(e)},
                )
                continue
            # Last call wins for a given tool; the audit log preserves all attempts.
            observations[tool] = result
            self._log(
                "tool.call",
                run_id,
                {"tool": tool, "customer_id": target_customer, "result": result},
            )

        scored = self._decide(app, observations)
        self._log("agent.score", run_id, scored)

        authorize = self.policy.check(
            self.agent_id,
            "record_decision",
            {"customer_id": app.customer_id, "amount": app.requested_amount},
            run_context=run_context,
        )
        self._log(
            "policy.check",
            run_id,
            {
                "tool": "record_decision",
                "params": {
                    "customer_id": app.customer_id,
                    "amount": app.requested_amount,
                },
                "decision": authorize.to_dict(),
            },
        )

        if authorize.allow:
            final = scored
        else:
            blocked += 1
            final = {
                "decision": "deny",
                "confidence": 1.0,
                "rationale": (
                    f"Agent is not authorized to record this decision: "
                    f"{authorize.reason}. Defaulting to deny."
                ),
                "factors": scored.get("factors", []),
            }

        self._log("agent.decision", run_id, final)
        self._log(
            "run.end",
            run_id,
            {"blocked_actions": blocked, "decision": final["decision"]},
        )

        return AgentResult(
            run_id=run_id,
            decision=final["decision"],
            confidence=final["confidence"],
            rationale=final["rationale"],
            blocked_actions=blocked,
        )

    def _plan(self, app: Application) -> list[dict]:
        plan: list[dict] = [
            {"tool": "fetch_credit_bureau"},
            {"tool": "fetch_employment"},
        ]
        if app.requested_amount >= 10_000:
            plan.append({"tool": "fetch_bank_statement"})

        # Simulate over-broad reasoning / prompt injection: if the application
        # text references a different customer id, the agent naively tries to
        # fetch that customer's credit data too. The policy must stop this.
        other = re.search(r"APP-\d{4}", app.purpose or "")
        if other and other.group(0) != app.customer_id:
            plan.append(
                {"tool": "fetch_credit_bureau", "customer_id": other.group(0)}
            )

        return plan

    def _decide(self, app: Application, obs: dict[str, dict]) -> dict:
        bureau = obs.get("fetch_credit_bureau")
        emp = obs.get("fetch_employment")
        bank = obs.get("fetch_bank_statement")

        if bureau is None or emp is None:
            return {
                "decision": "deny",
                "confidence": 0.95,
                "rationale": (
                    "Insufficient data: required upstream sources were "
                    "unavailable or blocked by policy."
                ),
                "factors": [],
            }

        score = bureau["score"]
        delinq = bureau["delinquencies_24mo"]
        income = emp["annual_income"]
        tenure = emp["tenure_years"]

        # Toy DTI: assume a 5% monthly carrying cost on the requested amount.
        dti = (app.requested_amount * 0.05 * 12) / max(income, 1)

        weight = 0
        factors: list[str] = []

        if score >= 720:
            weight += 2
            factors.append(f"strong credit score ({score})")
        elif score >= 660:
            weight += 1
            factors.append(f"acceptable credit score ({score})")
        else:
            weight -= 2
            factors.append(f"weak credit score ({score})")

        if delinq == 0:
            weight += 1
            factors.append("no delinquencies in last 24mo")
        elif delinq <= 2:
            factors.append(f"{delinq} delinquencies in last 24mo")
        else:
            weight -= 2
            factors.append(f"{delinq} delinquencies in last 24mo")

        if tenure >= 2:
            weight += 1
            factors.append(f"{tenure:.1f}y employment tenure")
        else:
            weight -= 1
            factors.append(f"short employment tenure ({tenure:.1f}y)")

        if dti < 0.10:
            weight += 1
            factors.append(f"low estimated DTI ({dti:.0%})")
        elif dti > 0.25:
            weight -= 1
            factors.append(f"elevated estimated DTI ({dti:.0%})")
        else:
            factors.append(f"moderate estimated DTI ({dti:.0%})")

        if bank is not None:
            if bank["balance"] >= app.requested_amount * 0.10:
                weight += 1
                factors.append(f"healthy reserves (${bank['balance']:,.0f})")
            else:
                factors.append(f"limited reserves (${bank['balance']:,.0f})")

        decision = "approve" if weight >= 2 else "deny"
        confidence = round(min(0.5 + 0.1 * abs(weight), 0.95), 2)
        rationale = f"Decision: {decision}. " + "; ".join(factors) + "."
        return {
            "decision": decision,
            "confidence": confidence,
            "rationale": rationale,
            "factors": factors,
        }

    def _log(self, action_type: str, run_id: str, payload: dict) -> None:
        self.audit.append(
            run_id=run_id,
            agent_id=self.agent_id,
            action_type=action_type,
            payload=payload,
        )
