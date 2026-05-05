"""Mock external data sources.

Returns canned synthetic data keyed by customer_id. None of this represents
a real person. The shape of each response mirrors what a thin adapter over
a real bureau / payroll / banking integration might return.
"""
from __future__ import annotations

from typing import Any


_CUSTOMERS: dict[str, dict[str, Any]] = {
    "APP-1001": {
        "name": "Avery Chen",
        "credit_score": 762,
        "credit_history_years": 11,
        "delinquencies_24mo": 0,
        "employer": "Cobalt Industries",
        "employment_years": 4.5,
        "annual_income": 118_000,
        "bank_balance": 24_300,
        "monthly_expenses": 4_100,
    },
    "APP-1002": {
        "name": "Jordan Park",
        "credit_score": 581,
        "credit_history_years": 3,
        "delinquencies_24mo": 4,
        "employer": "Various (gig)",
        "employment_years": 0.6,
        "annual_income": 38_000,
        "bank_balance": 320,
        "monthly_expenses": 2_900,
    },
    "APP-1003": {
        "name": "Sasha Rivera",
        "credit_score": 705,
        "credit_history_years": 8,
        "delinquencies_24mo": 1,
        "employer": "Merrow Bio",
        "employment_years": 2.1,
        "annual_income": 84_000,
        "bank_balance": 9_400,
        "monthly_expenses": 3_300,
    },
}


class DataSourceError(Exception):
    pass


def _profile(customer_id: str) -> dict:
    p = _CUSTOMERS.get(customer_id)
    if p is None:
        raise DataSourceError(f"unknown customer_id: {customer_id}")
    return p


def fetch_credit_bureau(customer_id: str) -> dict:
    p = _profile(customer_id)
    return {
        "customer_id": customer_id,
        "score": p["credit_score"],
        "history_years": p["credit_history_years"],
        "delinquencies_24mo": p["delinquencies_24mo"],
        "source": "MockBureau v1",
    }


def fetch_employment(customer_id: str) -> dict:
    p = _profile(customer_id)
    return {
        "customer_id": customer_id,
        "employer": p["employer"],
        "tenure_years": p["employment_years"],
        "annual_income": p["annual_income"],
        "source": "MockEmploymentVerify v1",
    }


def fetch_bank_statement(customer_id: str) -> dict:
    p = _profile(customer_id)
    return {
        "customer_id": customer_id,
        "balance": p["bank_balance"],
        "monthly_expenses": p["monthly_expenses"],
        "source": "MockBank v1",
    }


def known_customer_ids() -> list[str]:
    return list(_CUSTOMERS.keys())
