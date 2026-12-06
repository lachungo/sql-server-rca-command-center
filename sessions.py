"""
SQL-IT-Tech RCA Command Center - session list, sp_who2 / sp_WhoIsActive style (v0.7)

Only what a DBA needs to act on blocking: session, blocked by, how long, application,
host and IP address, login, database, wait, and the query text. For a head blocker the
console also writes a KILL script for a person to copy, with an approval header and a
same-session check. The console itself never runs KILL: it only reads.
"""
from __future__ import annotations

import db
import live_health

SESSIONS_SQL = """
SELECT TOP (300)
       s.session_id,
       NULLIF(r.blocking_session_id, 0)                              AS blocked_by,
       s.status                                                      AS session_status,
       r.status                                                      AS request_status,
       r.command,
       DB_NAME(COALESCE(r.database_id, s.database_id))               AS database_name,
       s.login_name, s.host_name, c.client_net_address               AS ip_address,
       s.program_name,
       CONVERT(varchar(19), s.login_time, 120)                       AS login_time,
       r.wait_type, r.wait_time                                      AS wait_ms, r.wait_resource,
       DATEDIFF(SECOND, r.start_time, GETDATE())                     AS request_sec,
       s.open_transaction_count                                      AS open_tran,
       DATEDIFF(SECOND, tx.began, GETDATE())                         AS tran_sec,
       CASE WHEN r.session_id IS NULL THEN DATEDIFF(SECOND, s.last_request_end_time, GETDATE()) END AS idle_sec,
       r.cpu_time                                                    AS cpu_ms,
       COALESCE(r.logical_reads, s.logical_reads)                    AS logical_reads,
       COALESCE(
           SUBSTRING(t.text, r.statement_start_offset / 2 + 1,
                     (CASE r.statement_end_offset WHEN -1 THEN DATALENGTH(t.text) ELSE r.statement_end_offset END
                      - r.statement_start_offset) / 2 + 1),
           ib.event_info)                                            AS query_text,
       OBJECT_NAME(t.objectid, t.dbid)                               AS object_name
FROM sys.dm_exec_sessions AS s
LEFT JOIN sys.dm_exec_requests AS r ON r.session_id = s.session_id
OUTER APPLY (SELECT TOP (1) client_net_address FROM sys.dm_exec_connections AS c
             WHERE c.session_id = s.session_id) AS c
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) AS t
OUTER APPLY sys.dm_exec_input_buffer(s.session_id, NULL) AS ib
OUTER APPLY (SELECT MIN(at.transaction_begin_time) AS began
             FROM sys.dm_tran_session_transactions AS st
             JOIN sys.dm_tran_active_transactions AS at ON at.transaction_id = st.transaction_id
             WHERE st.session_id = s.session_id) AS tx
WHERE s.is_user_process = 1
  AND s.session_id <> @@SPID
  AND ISNULL(s.program_name, N'') NOT LIKE ? + N'%'
  AND (? = N'all'
       OR r.session_id IS NOT NULL
       OR s.open_transaction_count > 0)
ORDER BY s.session_id;"""


def _dur(sec) -> str:
    if sec is None:
        return "-"
    sec = int(sec)
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {(sec % 3600) // 60:02d}m"


def kill_script(r: dict, blocked: int) -> str:
    sid = r["session_id"]
    return f"""-- ============================================================================
-- KILL head blocker session {sid}    (written by RCA Command Center; it never runs this itself)
-- ----------------------------------------------------------------------------
-- APPROVAL REQUIRED: the APPLICATION OWNER must approve before this is run.
--   Application : {r.get('program_name') or '-'}
--   Host / IP   : {r.get('host_name') or '-'} / {r.get('ip_address') or '-'}
--   Login       : {r.get('login_name') or '-'}
--   Database    : {r.get('database_name') or '-'}
--   Blocking    : {blocked} session(s)
--   Approved by : ____________________   Ticket / change: ____________   Time: ________
--
-- What KILL does: it ROLLS BACK everything session {sid} has not committed. The rollback can
-- take as long as the work already done, and the locks stay held until it finishes.
-- ============================================================================

-- 1) Make sure it is still the same session (session IDs are reused).
--    login_time must be {r.get('login_time')} and the login/host must match the lines above.
SELECT session_id, login_name, host_name, program_name, login_time, open_transaction_count
FROM sys.dm_exec_sessions
WHERE session_id = {sid};

-- 2) Only after approval, and only if step 1 matches:
-- KILL {sid};

-- 3) Watch the rollback progress:
-- KILL {sid} WITH STATUSONLY;
"""


def get_sessions(mode: str = "blocking", inst=None, with_kill: bool = True, database: str | None = None) -> dict:
    mode = mode if mode in ("blocking", "active", "all") else "blocking"
    if live_health.live_source() == "demo":
        rows = [dict(r) for r in DEMO]
        if mode != "all":
            rows = [r for r in rows if r.get("request_status") or (r.get("open_tran") or 0) > 0]
    else:
        rows = live_health._query(SESSIONS_SQL, db.app_name(), "all" if mode == "all" else "active", inst=inst)
    by_id = {r["session_id"]: r for r in rows}
    blocks: dict = {}
    for r in rows:
        if r.get("blocked_by"):
            blocks.setdefault(r["blocked_by"], []).append(r["session_id"])

    def total_blocked(sid, seen=None):
        seen = seen or set()
        out = 0
        for v in blocks.get(sid, []):
            if v not in seen:
                seen.add(v)
                out += 1 + total_blocked(v, seen)
        return out

    for r in rows:
        sid = r["session_id"]
        r["blocking_count"] = total_blocked(sid)
        r["is_head_blocker"] = bool(r["blocking_count"]) and not r.get("blocked_by")
        if r.get("blocked_by"):
            r["role"] = "BLOCKED"
            r["duration_sec"] = round((r.get("wait_ms") or 0) / 1000)
            r["duration_what"] = "waiting on the lock"
        elif r["is_head_blocker"]:
            r["role"] = "HEAD BLOCKER"
            idle = r.get("idle_sec")
            r["duration_sec"] = r.get("tran_sec") if r.get("tran_sec") is not None else r.get("request_sec")
            r["duration_what"] = ("transaction open, session idle " + _dur(idle)) if idle is not None else "transaction open"
        elif r["blocking_count"]:
            r["role"] = "BLOCKING"
            r["duration_sec"] = r.get("request_sec") or r.get("tran_sec")
            r["duration_what"] = "running"
        else:
            r["role"] = "ACTIVE" if r.get("request_status") else ("IDLE, OPEN TRANSACTION" if (r.get("open_tran") or 0) else "IDLE")
            r["duration_sec"] = r.get("request_sec") if r.get("request_status") else (r.get("tran_sec") or r.get("idle_sec"))
            r["duration_what"] = "running" if r.get("request_status") else "idle"
        r["duration"] = _dur(r["duration_sec"])
        r["query_text"] = (r.get("query_text") or "").strip()
        if with_kill and r["is_head_blocker"]:
            r["kill_script"] = kill_script(r, r["blocking_count"])
    involved = {sid for sid in by_id if blocks.get(sid)} | {r["session_id"] for r in rows if r.get("blocked_by")}
    if mode == "blocking":
        rows = [r for r in rows if r["session_id"] in involved]
    if database:
        # Sessions in the database, plus every session up their blocking chain (a head blocker working in
        # another database still blocks this one's users, so it must stay visible).
        low = database.lower()
        keep = {r["session_id"] for r in rows if (r.get("database_name") or "").lower() == low}
        frontier = list(keep)
        while frontier:
            sid = frontier.pop()
            up = by_id.get(sid, {}).get("blocked_by")
            if up and up not in keep and up in by_id:
                keep.add(up)
                frontier.append(up)
        rows = [r for r in rows if r["session_id"] in keep]
        for r in rows:
            r["other_database"] = (r.get("database_name") or "").lower() != low
    order = {"HEAD BLOCKER": 0, "BLOCKING": 1, "BLOCKED": 2, "IDLE, OPEN TRANSACTION": 3, "ACTIVE": 4, "IDLE": 5}
    rows.sort(key=lambda r: (order.get(r["role"], 9), -(r["blocking_count"] or 0), -(r["duration_sec"] or 0)))
    return {"source": live_health.live_source(), "mode": mode, "sessions": rows, "database_scope": database,
            "head_blockers": sum(1 for r in rows if r["is_head_blocker"]),
            "blocked": sum(1 for r in rows if r.get("blocked_by")),
            "note": "KILL scripts are written for a person to copy after the application owner approves. "
                    "This console never runs KILL."}


DEMO = [
    {"session_id": 60, "blocked_by": None, "session_status": "sleeping", "request_status": None, "command": None,
     "database_name": "BlockingLab", "login_name": "DEMO\\analyst", "host_name": "DEMO-WS17", "ip_address": "10.20.4.17",
     "program_name": "Microsoft SQL Server Management Studio - Query", "login_time": "2026-12-05 19:38:02",
     "wait_type": None, "wait_ms": None, "wait_resource": None, "request_sec": None, "open_tran": 1, "tran_sec": 89,
     "idle_sec": 86, "cpu_ms": None, "logical_reads": 412, "object_name": None,
     "query_text": "BEGIN TRANSACTION; UPDATE dbo.Orders SET Status = 'PROCESSING' WHERE OrderID BETWEEN 1 AND 100;"},
    {"session_id": 63, "blocked_by": 60, "session_status": "running", "request_status": "suspended", "command": "SELECT",
     "database_name": "BlockingLab", "login_name": "DEMO\\svc_reports", "host_name": "DEMO-APP03", "ip_address": "10.20.1.33",
     "program_name": "ReportService", "login_time": "2026-12-05 08:00:11", "wait_type": "LCK_M_S", "wait_ms": 81200,
     "wait_resource": "KEY: 6:72057594045792256 (f84b73ce9e8d)", "request_sec": 81, "open_tran": 1, "tran_sec": 81,
     "idle_sec": None, "cpu_ms": 2, "logical_reads": 3, "object_name": None,
     "query_text": "SELECT OrderID, Status FROM dbo.Orders WHERE OrderID = 50"},
    {"session_id": 66, "blocked_by": 60, "session_status": "running", "request_status": "suspended", "command": "UPDATE",
     "database_name": "BlockingLab", "login_name": "DEMO\\svc_orders", "host_name": "DEMO-APP01", "ip_address": "10.20.1.21",
     "program_name": "OrderService", "login_time": "2026-12-05 07:59:40", "wait_type": "LCK_M_X", "wait_ms": 64000,
     "wait_resource": "KEY: 6:72057594045792256 (8194443284a0)", "request_sec": 64, "open_tran": 1, "tran_sec": 64,
     "idle_sec": None, "cpu_ms": 1, "logical_reads": 6, "object_name": "usp_ShipOrder",
     "query_text": "UPDATE dbo.Orders SET Status = 'SHIPPED' WHERE OrderID = @OrderID"},
    {"session_id": 71, "blocked_by": 66, "session_status": "running", "request_status": "suspended", "command": "SELECT",
     "database_name": "BlockingLab", "login_name": "DEMO\\svc_billing", "host_name": "DEMO-APP02", "ip_address": "10.20.1.22",
     "program_name": "BillingService", "login_time": "2026-12-05 08:01:05", "wait_type": "LCK_M_S", "wait_ms": 40100,
     "wait_resource": "KEY: 6:72057594045792256 (8194443284a0)", "request_sec": 40, "open_tran": 0, "tran_sec": None,
     "idle_sec": None, "cpu_ms": 1, "logical_reads": 2, "object_name": None,
     "query_text": "SELECT Amount FROM dbo.Orders WHERE OrderID = 77"},
    {"session_id": 88, "blocked_by": None, "session_status": "running", "request_status": "running", "command": "SELECT",
     "database_name": "BlockingLab", "login_name": "DEMO\\svc_reports", "host_name": "DEMO-APP03", "ip_address": "10.20.1.33",
     "program_name": "ReportService", "login_time": "2026-12-05 08:00:11", "wait_type": "PAGEIOLATCH_SH", "wait_ms": 12,
     "wait_resource": None, "request_sec": 412, "open_tran": 0, "tran_sec": None, "idle_sec": None, "cpu_ms": 188400,
     "logical_reads": 18400211, "object_name": "usp_CustomerOrderHistory",
     "query_text": "SELECT o.OrderID, o.Amount, o.Status, c.CustomerName FROM dbo.Orders AS o JOIN dbo.Customers AS c ON c.CustomerID = o.CustomerID WHERE o.CustomerRef = @CustomerRef"},
    {"session_id": 52, "blocked_by": None, "session_status": "sleeping", "request_status": None, "command": None,
     "database_name": "DemoDB", "login_name": "DEMO\\svc_orders", "host_name": "DEMO-APP01", "ip_address": "10.20.1.21",
     "program_name": "OrderService", "login_time": "2026-12-05 07:59:40", "wait_type": None, "wait_ms": None,
     "wait_resource": None, "request_sec": None, "open_tran": 0, "tran_sec": None, "idle_sec": 3, "cpu_ms": None,
     "logical_reads": 90, "object_name": None, "query_text": "exec dbo.usp_GetOrder @OrderID=7"},
]
