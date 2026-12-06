"""
BlockWatch core (v0.1) - SQL-IT-Tech Solutions
Runs the read-only blocking-chain query and turns the rows into
chains, a severity and an evidence-based diagnosis.
BlockWatch never changes anything on the server.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from db import get_connection

BASE_DIR = Path(__file__).resolve().parent
CHAIN_SQL_PATH = BASE_DIR / "sql" / "blockwatch_chain.sql"
TEXT_FIELDS = ("current_statement", "last_batch_text")
MAX_TEXT = 1500
INTERACTIVE_TOOLS = ("Management Studio", "Azure Data Studio", "sqlcmd", "DBeaver", "Toad")


# ---------------------------------------------------------------- helpers
def _fmt(seconds) -> str:
    """Human-friendly duration."""
    if seconds is None:
        return "unknown"
    seconds = int(round(float(seconds)))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60}m"


def _clean_value(key, value):
    if isinstance(value, datetime):
        return value.isoformat(sep=" ", timespec="seconds")
    if key in TEXT_FIELDS and isinstance(value, str):
        value = " ".join(value.split())
        if len(value) > MAX_TEXT:
            value = value[:MAX_TEXT] + " ...[truncated]"
    return value


# ---------------------------------------------------------------- data access
def fetch_rows(inst: dict | None = None):
    """Run the chain query. Returns (server_info, rows)."""
    import db
    sql = CHAIN_SQL_PATH.read_text(encoding="utf-8-sig")
    conn = db.connect_instance(inst) if inst else get_connection("live")
    try:
        cur = conn.cursor()
        info_row = cur.execute(
            "SELECT @@SERVERNAME AS server_name, "
            "CONVERT(varchar(33), SYSDATETIMEOFFSET(), 126) AS captured_at;"
        ).fetchone()
        info = {"server_name": info_row.server_name, "captured_at": info_row.captured_at}

        cur.execute(sql)
        # Skip any result that is not a row set (defensive)
        while cur.description is None:
            if not cur.nextset():
                return info, []
        cols = [c[0] for c in cur.description]
        rows = [{k: _clean_value(k, v) for k, v in zip(cols, r)} for r in cur.fetchall()]
        return info, rows
    finally:
        conn.close()


# ---------------------------------------------------------------- shaping
def _node(r: dict) -> dict:
    node = {
        "session_id": r["session_id"],
        "role": "HEAD BLOCKER" if r["chain_level"] == 0 else "BLOCKED",
        "chain_level": r["chain_level"],
        "blocked_by": r["blocked_by"],
        "session_status": r["session_status"],
        "request_status": r["request_status"],
        "wait_type": r["wait_type"],
        "wait_sec": None if r["wait_ms"] is None else round(r["wait_ms"] / 1000, 1),
        "wait_lock_mode": r["wait_lock_mode"],
        "waiting_on_object": r["waiting_on_object"],
        "wait_resource": r["wait_resource"],
        "database": r["database_name"],
        "login": r["login_name"],
        "host": r["host_name"],
        "program": r["program_name"],
        "open_transactions": r["open_transaction_count"],
        "transaction_started": r["tran_begin_time"],
        "transaction_age_sec": r["tran_age_sec"],
        "idle_sec": r["idle_sec"],
        "current_statement": r["current_statement"],
        "last_batch_text": r["last_batch_text"],
        "blocking": [],
    }
    if r["chain_level"] == 0:
        node["locks_held"] = r["locks_held"]
    return node


def _severity(max_wait_sec: float, victims: int) -> str:
    if max_wait_sec >= 60 or victims >= 10:
        return "HIGH"
    if max_wait_sec >= 10 or victims >= 3:
        return "MEDIUM"
    return "LOW"


def diagnose(head: dict, victims: list[dict]) -> dict:
    """Evidence-based diagnosis. Suggests actions; never performs them."""
    findings, actions = [], []
    sid = head["session_id"]
    program = head["program"] or "unknown program"
    who = f"login '{head['login']}' on host '{head['host']}' using {program}"
    max_wait = max((v["wait_sec"] or 0 for v in victims), default=0)

    if head["session_status"] == "sleeping" and (head["open_transactions"] or 0) > 0:
        pattern = "IDLE_SESSION_WITH_OPEN_TRANSACTION"
        findings.append(
            f"Session {sid} is not running anything. It has been idle for {_fmt(head['idle_sec'])} "
            f"but its transaction, opened {_fmt(head['transaction_age_sec'])} ago, is still open, "
            f"so it keeps all of its locks."
        )
        findings.append(
            "This usually means a COMMIT or ROLLBACK never ran: a missing commit in code, "
            "an error path without a rollback, or a query window left open."
        )
        actions.append(f"Contact the owner of session {sid} ({who}) and ask them to COMMIT or ROLLBACK.")
    elif head.get("wait_type") == "WAITFOR" and (head["open_transactions"] or 0) > 0:
        pattern = "WAITFOR_INSIDE_OPEN_TRANSACTION"
        findings.append(
            f"Session {sid} is sitting in a WAITFOR delay inside an open transaction (opened "
            f"{_fmt(head['transaction_age_sec'])} ago). It does no work but keeps every lock it took."
        )
        actions.append(f"Find the code path that waits inside the transaction ({who}) and move the delay "
                       f"outside BEGIN/COMMIT, or ask the owner to end it.")
    elif head["request_status"] in ("running", "runnable", "suspended"):
        pattern = "ACTIVE_LONG_RUNNING_STATEMENT"
        findings.append(
            f"Session {sid} is actively executing (request status {head['request_status']}, "
            f"wait {head['wait_type'] or 'none'}) and holds its locks while it runs."
        )
        actions.append(
            "If it is close to finishing, let it complete. Otherwise review the statement's plan "
            "and indexing, and shorten the transaction scope."
        )
    else:
        pattern = "OTHER"
        findings.append(f"Session {sid} is the root of the chain (session status {head['session_status']}).")
        actions.append(f"Review what session {sid} is doing with its owner ({who}).")

    if any(t in program for t in INTERACTIVE_TOOLS):
        findings.append(
            f"The head blocker is an interactive tool ({program}), so a person, not an application, "
            f"is most likely holding the transaction."
        )
    if (head.get("locks_held") or 0) >= 5000:
        findings.append(
            f"It holds {head['locks_held']} locks: lock escalation to a table lock is possible, "
            f"and rolling it back could take a while."
        )
    if (head["transaction_age_sec"] or 0) >= 300:
        findings.append("The transaction has been open for over 5 minutes, which also prevents transaction log truncation.")

    objects = sorted({v["waiting_on_object"] for v in victims if v["waiting_on_object"]})
    findings.append(
        f"{len(victims)} session(s) are waiting behind it; the longest wait is {_fmt(max_wait)}"
        + (f", on {', '.join(objects)}." if objects else ".")
    )

    actions.append(
        f"Last resort, only with approval: KILL {sid}; - this rolls back all of its uncommitted work, "
        f"and the rollback itself can take time."
    )
    prevent = "Prevent recurrence: keep transactions short and always pair BEGIN TRAN with COMMIT/ROLLBACK inside TRY/CATCH."
    if any(v["wait_lock_mode"] in ("S", "IS") for v in victims):
        prevent += (" Readers are blocked by writers here, so READ_COMMITTED_SNAPSHOT is worth "
                    "evaluating (test first: it adds tempdb version store load).")
    actions.append(prevent)

    return {
        "pattern": pattern,
        "findings": findings,
        "suggested_actions": actions,
        "requires_human_approval": True,
        "note": "BlockWatch is read-only. It never runs KILL or changes anything.",
    }


def build_chains(rows: list[dict]) -> list[dict]:
    by_head: dict[int, list[dict]] = {}
    for r in rows:
        by_head.setdefault(r["head_id"], []).append(r)

    chains = []
    for head_id, members in by_head.items():
        nodes = {m["session_id"]: _node(m) for m in members}
        for m in members:  # rows arrive in tree order
            parent = m["blocked_by"]
            if parent and parent in nodes:
                nodes[parent]["blocking"].append(nodes[m["session_id"]])
        head = nodes[head_id]
        victims = [nodes[m["session_id"]] for m in members if m["chain_level"] > 0]
        max_wait = max((v["wait_sec"] or 0 for v in victims), default=0)
        chains.append({
            "head_blocker": head,
            "sessions_blocked_total": len(victims),
            "max_wait_sec": max_wait,
            "objects_involved": sorted({v["waiting_on_object"] for v in victims if v["waiting_on_object"]}),
            "severity": _severity(max_wait, len(victims)),
            "diagnosis": diagnose(head, victims),
        })

    chains.sort(key=lambda c: (-c["sessions_blocked_total"], -c["max_wait_sec"]))
    return chains


def _demo_snapshot() -> dict:
    fx = json.loads((BASE_DIR / "fixtures" / "live_demo.json").read_text(encoding="utf-8"))["blocking"]

    def flat(n):
        out = []
        for c in n["blocking"]:
            out.append(c)
            out.extend(flat(c))
        return out

    for c in fx["chains"]:
        c["diagnosis"] = diagnose(c["head_blocker"], flat(c["head_blocker"]))
    fx["source"] = "demo"
    return fx


def get_snapshot(inst: dict | None = None) -> dict:
    import os
    if os.getenv("LIVE_SOURCE", "sql").strip().lower() == "demo":
        return _demo_snapshot()
    info, rows = fetch_rows(inst)
    chains = build_chains(rows)
    return {
        "tool": "BlockWatch MCP v0.1 - SQL-IT-Tech Solutions",
        **info,
        "blocking_detected": bool(chains),
        "chain_count": len(chains),
        "sessions_blocked_total": sum(c["sessions_blocked_total"] for c in chains),
        "chains": chains,
    }


# ---------------------------------------------------------------- CLI view
def render_text(s: dict) -> str:
    lines = [f"BlockWatch  server={s['server_name']}  captured={s['captured_at']}"]
    if not s["chains"]:
        lines.append("No blocking detected.")
        return "\n".join(lines)

    for i, c in enumerate(s["chains"], 1):
        lines.append("")
        lines.append(
            f"Chain {i}  severity={c['severity']}  blocked={c['sessions_blocked_total']}  "
            f"longest_wait={_fmt(c['max_wait_sec'])}  pattern={c['diagnosis']['pattern']}"
        )

        def walk(n, depth):
            pad = "    " * depth
            if depth == 0:
                lines.append(
                    f"{pad}HEAD {n['session_id']}  [{n['session_status']}]  {n['login']}@{n['host']}  "
                    f"open_tran={n['open_transactions']}  idle={_fmt(n['idle_sec'])}  locks_held={n.get('locks_held')}"
                )
            else:
                lines.append(
                    f"{pad}└─ {n['session_id']}  {n['wait_type']} ({n['wait_lock_mode']}) "
                    f"{_fmt(n['wait_sec'])}  on {n['waiting_on_object'] or n['wait_resource']}"
                )
            for child in n["blocking"]:
                walk(child, depth + 1)

        walk(c["head_blocker"], 0)
        lines.append("  Findings:")
        lines += [f"   - {f}" for f in c["diagnosis"]["findings"]]
        lines.append("  Suggested actions:")
        lines += [f"   - {a}" for a in c["diagnosis"]["suggested_actions"]]
    return "\n".join(lines)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    parser = argparse.ArgumentParser(description="BlockWatch - who is blocking?")
    parser.add_argument("--json", action="store_true", help="print the raw JSON snapshot")
    args = parser.parse_args()
    snap = get_snapshot()
    print(json.dumps(snap, indent=2, default=str) if args.json else render_text(snap))


if __name__ == "__main__":
    main()
