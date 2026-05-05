"""Happy-path approval: strong applicant, mid-size loan."""
from __future__ import annotations

from src.agent import Agent, Application
from src.audit_log import AuditLog
from src.policy_engine import Policy


def main() -> None:
    audit = AuditLog("audit.db")
    policy = Policy.from_yaml("policies/default.yaml")
    agent = Agent("loan-agent-prod", policy, audit)

    app = Application(
        customer_id="APP-1001",
        requested_amount=15_000,
        purpose="home improvement",
    )
    result = agent.run(app)

    print(f"run_id={result.run_id}")
    print(f"decision={result.decision} confidence={result.confidence:.0%}")
    print(f"blocked={result.blocked_actions}")
    print(result.rationale)


if __name__ == "__main__":
    main()
