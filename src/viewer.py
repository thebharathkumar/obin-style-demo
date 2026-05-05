"""Streamlit-based replayable trace viewer for the audit log.

Run from the project root:

    streamlit run src/viewer.py

The viewer loads the SQLite audit log, runs the full chain verification on
load, and lets you inspect each run step-by-step. Policy denials show in
red; tool calls show their full result; the final decision is highlighted
with its rationale.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path

# Allow running via `streamlit run src/viewer.py` from the project root.
_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

import streamlit as st  # noqa: E402

from src.audit_log import AuditLog  # noqa: E402


def _fmt(payload: dict) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, default=str)


def _ts(unix_ts: float) -> str:
    return datetime.fromtimestamp(unix_ts).strftime("%H:%M:%S")


def main() -> None:
    st.set_page_config(
        page_title="Auditable Credit Agent",
        layout="wide",
    )
    st.title("Auditable Credit Agent")
    st.caption(
        "Replayable, tamper-evident audit log for a toy credit-decisioning agent. "
        "See the README for design tradeoffs and what's missing for production."
    )

    db_path = os.environ.get("AUDIT_DB", "audit.db")
    if not Path(db_path).exists():
        st.warning(
            f"No audit log at `{db_path}`. Run a scenario first, e.g. "
            "`python -m scripts.run_approval`."
        )
        return

    audit = AuditLog(db_path)
    runs = audit.runs()
    if not runs:
        st.info("Audit log is empty.")
        return

    with st.sidebar:
        st.subheader("Chain integrity")
        ok, err = audit.verify()
        if ok:
            st.success("Audit chain verified")
        else:
            st.error(f"Chain broken: {err}")
        st.caption(
            "`verify()` walks every entry and re-derives its HMAC. "
            "Any mid-stream edit invalidates every entry from that point on."
        )

        st.subheader("Run")
        labels = {
            r["run_id"]: f"{datetime.fromtimestamp(r['started']).strftime('%H:%M:%S')} · {r['run_id']} ({r['n_entries']})"
            for r in runs
        }
        selected = st.radio(
            "Select a run",
            options=list(labels.keys()),
            format_func=lambda r: labels[r],
            label_visibility="collapsed",
        )

    entries = audit.run_entries(selected)
    by_type = {e.action_type: e for e in entries}
    start = by_type.get("run.start")
    decision = by_type.get("agent.decision")
    end = by_type.get("run.end")

    col1, col2 = st.columns([3, 1])
    with col1:
        if start:
            app = start.payload.get("application", {})
            st.markdown(
                f"**Application** · customer `{app.get('customer_id')}` "
                f"requested **${app.get('requested_amount', 0):,.0f}** "
                f"for _{app.get('purpose', '?')}_"
            )
            st.markdown(f"**Agent** · `{start.payload.get('agent_id')}`")

    with col2:
        if decision:
            d = decision.payload
            verdict = d.get("decision", "?").upper()
            color = "green" if verdict == "APPROVE" else "red"
            st.markdown(
                f"### :{color}[{verdict}]\n"
                f"confidence {d.get('confidence', 0):.0%}"
            )

    if decision:
        st.write(decision.payload.get("rationale", ""))

    if end and end.payload.get("blocked_actions"):
        st.warning(
            f"{end.payload['blocked_actions']} action(s) blocked by policy "
            "during this run."
        )

    st.divider()
    st.subheader("Trace")

    for e in entries:
        label = _step_label(e)
        with st.expander(label, expanded=False):
            st.code(_fmt(e.payload), language="json")
            st.caption(
                f"seq={e.seq} · ts={_ts(e.timestamp)} · "
                f"sig=`{e.hmac_sig[:16]}…`"
            )


def _step_label(entry) -> str:
    seq = f"#{entry.seq}"
    t = entry.action_type
    p = entry.payload

    if t == "policy.check":
        d = p.get("decision", {})
        icon = "ALLOW" if d.get("allow") else "DENY"
        tool = p.get("tool")
        reason = d.get("reason", "")
        return f"{seq} · policy.check · [{icon}] {tool} — {reason}"
    if t == "tool.call":
        return f"{seq} · tool.call · {p.get('tool')} ({p.get('customer_id')})"
    if t == "tool.error":
        return f"{seq} · tool.error · {p.get('tool')} — {p.get('error')}"
    if t == "agent.plan":
        steps = ", ".join(s["tool"] for s in p.get("steps", []))
        return f"{seq} · agent.plan · [{steps}]"
    if t == "agent.score":
        return f"{seq} · agent.score · {p.get('decision')} ({p.get('confidence', 0):.0%})"
    if t == "agent.decision":
        return f"{seq} · agent.decision · {p.get('decision', '?').upper()}"
    if t == "run.start":
        return f"{seq} · run.start"
    if t == "run.end":
        return f"{seq} · run.end · {p.get('decision')}"
    return f"{seq} · {t}"


if __name__ == "__main__":
    main()
