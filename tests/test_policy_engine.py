from __future__ import annotations

from pathlib import Path

import pytest

from src.policy_engine import Policy


@pytest.fixture
def policy(tmp_path: Path) -> Policy:
    cfg = """
agents:
  - id: a
    allowed_tools: [fetch_credit_bureau, fetch_bank_statement, record_decision]
    scope:
      max_decision_amount: 10000
      tool_rules:
        fetch_bank_statement:
          requires_amount_above: 5000
"""
    p = tmp_path / "p.yaml"
    p.write_text(cfg)
    return Policy.from_yaml(p)


def test_unknown_agent_denied(policy: Policy) -> None:
    d = policy.check("ghost", "fetch_credit_bureau", {"customer_id": "X"})
    assert not d.allow
    assert d.rule == "agent.unknown"


def test_disallowed_tool(policy: Policy) -> None:
    d = policy.check("a", "drop_tables", {"customer_id": "X"})
    assert not d.allow
    assert d.rule == "tool.not_allowed"


def test_amount_above_max(policy: Policy) -> None:
    d = policy.check("a", "record_decision", {"customer_id": "X", "amount": 50000})
    assert not d.allow
    assert d.rule == "scope.amount"


def test_amount_within_max(policy: Policy) -> None:
    d = policy.check("a", "record_decision", {"customer_id": "X", "amount": 5000})
    assert d.allow


def test_cross_customer_denied(policy: Policy) -> None:
    d = policy.check(
        "a",
        "fetch_credit_bureau",
        {"customer_id": "Y"},
        run_context={"customer_id": "X"},
    )
    assert not d.allow
    assert d.rule == "scope.customer_id"


def test_same_customer_allowed(policy: Policy) -> None:
    d = policy.check(
        "a",
        "fetch_credit_bureau",
        {"customer_id": "X"},
        run_context={"customer_id": "X"},
    )
    assert d.allow


def test_bank_gated_below_threshold(policy: Policy) -> None:
    d = policy.check(
        "a",
        "fetch_bank_statement",
        {"customer_id": "X", "application_amount": 1000},
    )
    assert not d.allow
    assert d.rule == "tool_rules.fetch_bank_statement.requires_amount_above"


def test_bank_allowed_above_threshold(policy: Policy) -> None:
    d = policy.check(
        "a",
        "fetch_bank_statement",
        {"customer_id": "X", "application_amount": 10000},
    )
    assert d.allow
