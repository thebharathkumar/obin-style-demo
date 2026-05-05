"""Tamper-evident, append-only audit log with HMAC-chained entries.

Every entry is signed with HMAC-SHA256 over the previous entry's signature
plus the current entry's content. Tampering with row N invalidates every
row from N onward unless the attacker also possesses the secret key.

This is a primitive — not regulatory-grade. See the README's "What's missing
for production" section for what a real version would need on top of this.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

GENESIS_HASH = "0" * 64
_DEFAULT_SECRET = b"demo-key-do-not-use-in-prod"


@dataclass(frozen=True)
class Entry:
    seq: int
    entry_id: str
    timestamp: float
    run_id: str
    agent_id: str
    action_type: str
    payload: dict
    prev_hash: str
    hmac_sig: str


def _canonicalize(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _sign(
    secret: bytes,
    prev_hash: str,
    ts: float,
    run_id: str,
    agent_id: str,
    action_type: str,
    payload: dict,
) -> str:
    msg = "|".join(
        [
            prev_hash,
            f"{ts:.6f}",
            run_id,
            agent_id,
            action_type,
            _canonicalize(payload),
        ]
    ).encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, db_path: str | Path, secret: bytes | None = None):
        self.db_path = str(db_path)
        if secret is None:
            env = os.environ.get("AUDIT_HMAC_KEY")
            secret = env.encode() if env else _DEFAULT_SECRET
        self.secret = secret
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id   TEXT NOT NULL UNIQUE,
                    timestamp  REAL NOT NULL,
                    run_id     TEXT NOT NULL,
                    agent_id   TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    payload    TEXT NOT NULL,
                    prev_hash  TEXT NOT NULL,
                    hmac_sig   TEXT NOT NULL
                )
                """
            )
            c.execute("CREATE INDEX IF NOT EXISTS idx_run ON entries(run_id, seq)")

    def append(
        self, run_id: str, agent_id: str, action_type: str, payload: dict
    ) -> Entry:
        with self._conn() as c:
            row = c.execute(
                "SELECT hmac_sig FROM entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["hmac_sig"] if row else GENESIS_HASH
            ts = time.time()
            sig = _sign(
                self.secret, prev_hash, ts, run_id, agent_id, action_type, payload
            )
            entry_id = uuid.uuid4().hex
            cur = c.execute(
                "INSERT INTO entries (entry_id, timestamp, run_id, agent_id, "
                "action_type, payload, prev_hash, hmac_sig) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry_id,
                    ts,
                    run_id,
                    agent_id,
                    action_type,
                    _canonicalize(payload),
                    prev_hash,
                    sig,
                ),
            )
            seq = cur.lastrowid
        return Entry(
            seq=seq,
            entry_id=entry_id,
            timestamp=ts,
            run_id=run_id,
            agent_id=agent_id,
            action_type=action_type,
            payload=payload,
            prev_hash=prev_hash,
            hmac_sig=sig,
        )

    def all_entries(self) -> list[Entry]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM entries ORDER BY seq ASC").fetchall()
        return [self._row_to_entry(r) for r in rows]

    def run_entries(self, run_id: str) -> list[Entry]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM entries WHERE run_id = ? ORDER BY seq ASC",
                (run_id,),
            ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def runs(self) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT run_id, MIN(timestamp) AS started, MAX(timestamp) AS ended, "
                "COUNT(*) AS n_entries "
                "FROM entries GROUP BY run_id ORDER BY started DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> Entry:
        return Entry(
            seq=row["seq"],
            entry_id=row["entry_id"],
            timestamp=row["timestamp"],
            run_id=row["run_id"],
            agent_id=row["agent_id"],
            action_type=row["action_type"],
            payload=json.loads(row["payload"]),
            prev_hash=row["prev_hash"],
            hmac_sig=row["hmac_sig"],
        )

    def verify(self) -> tuple[bool, str | None]:
        prev = GENESIS_HASH
        for entry in self.all_entries():
            if entry.prev_hash != prev:
                return False, f"chain broken at seq={entry.seq}: prev_hash mismatch"
            expected = _sign(
                self.secret,
                prev,
                entry.timestamp,
                entry.run_id,
                entry.agent_id,
                entry.action_type,
                entry.payload,
            )
            if not hmac.compare_digest(expected, entry.hmac_sig):
                return False, f"chain broken at seq={entry.seq}: signature mismatch"
            prev = entry.hmac_sig
        return True, None
