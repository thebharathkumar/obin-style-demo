from __future__ import annotations

import sqlite3
from pathlib import Path

from src.audit_log import GENESIS_HASH, AuditLog


def test_genesis_and_chain(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.db", secret=b"k")
    e1 = audit.append("r1", "agent-x", "tool.call", {"a": 1})
    e2 = audit.append("r1", "agent-x", "tool.call", {"a": 2})
    e3 = audit.append("r2", "agent-x", "tool.call", {"a": 3})

    assert e1.prev_hash == GENESIS_HASH
    assert e2.prev_hash == e1.hmac_sig
    assert e3.prev_hash == e2.hmac_sig

    ok, err = audit.verify()
    assert ok and err is None


def test_payload_tamper_detected(tmp_path: Path) -> None:
    db = tmp_path / "a.db"
    audit = AuditLog(db, secret=b"k")
    audit.append("r1", "agent-x", "tool.call", {"a": 1})
    audit.append("r1", "agent-x", "tool.call", {"a": 2})

    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE entries SET payload = ? WHERE seq = 1", ('{"a":99}',))

    ok, err = audit.verify()
    assert not ok
    assert err and "signature mismatch" in err


def test_prev_hash_tamper_detected(tmp_path: Path) -> None:
    db = tmp_path / "a.db"
    audit = AuditLog(db, secret=b"k")
    audit.append("r1", "a", "x", {"i": 0})
    audit.append("r1", "a", "x", {"i": 1})

    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE entries SET prev_hash = ? WHERE seq = 2", ("0" * 64,))

    ok, err = audit.verify()
    assert not ok
    assert err and "prev_hash mismatch" in err


def test_secret_change_detected(tmp_path: Path) -> None:
    db = tmp_path / "a.db"
    a1 = AuditLog(db, secret=b"original")
    a1.append("r1", "a", "x", {"i": 0})

    a2 = AuditLog(db, secret=b"different")
    ok, err = a2.verify()
    assert not ok
    assert err and "signature mismatch" in err


def test_run_filtering(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "a.db", secret=b"k")
    audit.append("r1", "a", "x", {"i": 0})
    audit.append("r2", "a", "x", {"i": 1})
    audit.append("r1", "a", "x", {"i": 2})

    r1 = audit.run_entries("r1")
    r2 = audit.run_entries("r2")
    assert [e.payload["i"] for e in r1] == [0, 2]
    assert [e.payload["i"] for e in r2] == [1]

    runs = {r["run_id"]: r for r in audit.runs()}
    assert runs["r1"]["n_entries"] == 2
    assert runs["r2"]["n_entries"] == 1
