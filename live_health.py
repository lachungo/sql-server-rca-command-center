"""
Live health modules - SQL-IT-Tech RCA Command Center (v0.3)

Read-only, junior-DBA friendly views of the live instance:
  * wait statistics (delta since last refresh, benign waits filtered, explained)
  * long-running queries with the live execution plan, interpreted
  * deadlocks from the system_health Extended Events session, explained
  * Query Store: top queries, multi-plan / parameter-sniffing suspects, plans
  * overview: the seven RCA domains lit from LIVE signals

LIVE_SOURCE=demo serves labelled demo data (no SQL Server needed).
Nothing here changes server state: no KILL, no plan forcing, no index creation.
"""
from __future__ import annotations

import json
import os
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import db
import plan_analyzer

BASE_DIR = Path(__file__).resolve().parent
LIVE_FIXTURE = BASE_DIR / "fixtures" / "live_demo.json"
DEMO_PLAN = BASE_DIR / "fixtures" / "demo_plan_orders.sqlplan"
DEMO_XDL = BASE_DIR / "fixtures" / "demo_deadlock.xdl"


def live_source() -> str:
    return os.getenv("LIVE_SOURCE", "sql").strip().lower()


def _clean(v):
    if isinstance(v, datetime):
        return v.isoformat(sep=" ", timespec="seconds")
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (bytes, bytearray)):
        return "0x" + v.hex().upper()
    return v


def _query(sql: str, *params, inst: dict | None = None) -> list[dict]:
    conn = db.connect_instance(inst) if inst else db.get_connection("live")
    try:
        cur = conn.cursor()
        cur.execute("SET LOCK_TIMEOUT 5000; SET DEADLOCK_PRIORITY LOW;")
        cur.execute(sql, *params)
        while cur.description is None:
            if not cur.nextset():
                return []
        cols = [c[0] for c in cur.description]
        return [{k: _clean(v) for k, v in zip(cols, r)} for r in cur.fetchall()]
    finally:
        conn.close()


def _key(inst) -> str:
    return str(inst["id"]) if inst else "env"


def _fixture() -> dict:
    return json.loads(LIVE_FIXTURE.read_text(encoding="utf-8"))


# =========================================================================
# WAIT STATISTICS
# =========================================================================
BENIGN = {
    "BROKER_EVENTHANDLER", "BROKER_RECEIVE_WAITFOR", "BROKER_TASK_STOP", "BROKER_TO_FLUSH", "BROKER_TRANSMITTER",
    "CHECKPOINT_QUEUE", "CHKPT", "CLR_AUTO_EVENT", "CLR_MANUAL_EVENT", "CLR_SEMAPHORE", "DBMIRROR_DBM_EVENT",
    "DBMIRROR_EVENTS_QUEUE", "DBMIRROR_WORKER_QUEUE", "DBMIRRORING_CMD", "DIRTY_PAGE_POLL", "DISPATCHER_QUEUE_SEMAPHORE",
    "EXECSYNC", "FSAGENT", "FT_IFTS_SCHEDULER_IDLE_WAIT", "FT_IFTSHC_MUTEX", "HADR_CLUSAPI_CALL",
    "HADR_FILESTREAM_IOMGR_IOCOMPLETION", "HADR_LOGCAPTURE_WAIT", "HADR_NOTIFICATION_DEQUEUE", "HADR_TIMER_TASK",
    "HADR_WORK_QUEUE", "KSOURCE_WAKEUP", "LAZYWRITER_SLEEP", "LOGMGR_QUEUE", "MEMORY_ALLOCATION_EXT",
    "ONDEMAND_TASK_QUEUE", "PARALLEL_REDO_DRAIN_WORKER", "PARALLEL_REDO_LOG_CACHE", "PARALLEL_REDO_TRAN_LIST",
    "PARALLEL_REDO_WORKER_SYNC", "PARALLEL_REDO_WORKER_WAIT_WORK", "PREEMPTIVE_OS_FLUSHFILEBUFFERS",
    "PREEMPTIVE_XE_GETTARGETSTATE", "PVS_PREALLOCATE", "PWAIT_ALL_COMPONENTS_INITIALIZED",
    "PWAIT_DIRECTLOGCONSUMER_GETNEXT", "PWAIT_EXTENSIBILITY_CLEANUP_TASK", "QDS_PERSIST_TASK_MAIN_LOOP_SLEEP",
    "QDS_ASYNC_QUEUE", "QDS_CLEANUP_STALE_QUERIES_TASK_MAIN_LOOP_SLEEP", "QDS_SHUTDOWN_QUEUE", "REDO_THREAD_PENDING_WORK",
    "REQUEST_FOR_DEADLOCK_SEARCH", "RESOURCE_QUEUE", "SERVER_IDLE_CHECK", "SLEEP_BPOOL_FLUSH", "SLEEP_DBSTARTUP",
    "SLEEP_DCOMSTARTUP", "SLEEP_MASTERDBREADY", "SLEEP_MASTERMDREADY", "SLEEP_MASTERUPGRADED", "SLEEP_MSDBSTARTUP",
    "SLEEP_SYSTEMTASK", "SLEEP_TASK", "SLEEP_TEMPDBSTARTUP", "SNI_HTTP_ACCEPT", "SOS_WORK_DISPATCHER",
    "SP_SERVER_DIAGNOSTICS_SLEEP", "SQLTRACE_BUFFER_FLUSH", "SQLTRACE_INCREMENTAL_FLUSH_SLEEP", "SQLTRACE_WAIT_ENTRIES",
    "UCS_SESSION_REGISTRATION", "VDI_CLIENT_OTHER", "WAIT_FOR_RESULTS", "WAITFOR", "WAITFOR_TASKSHUTDOWN",
    "WAIT_XTP_RECOVERY", "WAIT_XTP_HOST_WAIT", "WAIT_XTP_OFFLINE_CKPT_NEW_LOG", "WAIT_XTP_CKPT_CLOSE",
    "XE_DISPATCHER_JOIN", "XE_DISPATCHER_WAIT", "XE_TIMER_EVENT", "XE_LIVE_TARGET_TVF", "SOS_WORKER_MIGRATION",
    "BACKUPTHREAD", "STARTUP_DEPENDENCY_MANAGER", "SQLTRACE_FILE_BUFFER", "PREEMPTIVE_SP_SERVER_DIAGNOSTICS",
    # Extended Events housekeeping (incl. this console reading system_health files)
    "XE_FILE_TARGET_TVF", "PREEMPTIVE_XE_DISPATCHER", "XE_BUFFERMGR_ALLPROCESSED_EVENT", "XE_BUFFERMGR_FREEBUF_EVENT",
    "PREEMPTIVE_XE_SESSIONCOMMIT", "PREEMPTIVE_XE_TARGETINIT", "PREEMPTIVE_XE_TARGETFINALIZE",
    "PREEMPTIVE_XE_CALLBACKEXECUTE", "PREEMPTIVE_XE_GETTARGETSTATE", "XE_SERVICES_MUTEX", "XE_SESSION_CREATE_SYNC",
    "PREEMPTIVE_HADR_LEASE_MECHANISM", "PREEMPTIVE_OS_LIBRARYOPS", "PREEMPTIVE_OS_QUERYREGISTRY",
    "PREEMPTIVE_OS_AUTHENTICATIONOPS", "PREEMPTIVE_OS_GETPROCADDRESS", "PREEMPTIVE_OS_FILEOPS",
    "PREEMPTIVE_OS_WRITEFILE", "PREEMPTIVE_OS_CRYPTOPS", "PREEMPTIVE_OS_DECRYPTMESSAGE", "PREEMPTIVE_OS_ENCRYPTMESSAGE",
    "PREEMPTIVE_OS_DELETESECURITYCONTEXT", "PREEMPTIVE_OS_AUTHORIZATIONOPS", "PREEMPTIVE_OS_LOOKUPACCOUNTSID",
    "SOS_WORK_DISPATCHER", "SOS_PROCESS_AFFINITY_MUTEX", "CLR_AUTO_EVENT", "DBMIRROR_WORKER_QUEUE",
}

# prefix -> (domain, category, meaning, where to look next)
WAIT_MAP = [
    ("LCK_M_", "BLOCKING_WAIT_CHAIN", "Locking",
     "Sessions are waiting for locks held by other sessions.", "Open Live blocking to find the head blocker."),
    ("PAGEIOLATCH_", "IO_STORAGE_LATENCY", "Data file reads",
     "Queries wait for data pages to be read from disk into memory.",
     "Look for large scans in Long-running queries / Query Store, then check file latency."),
    ("WRITELOG", "TRANSACTION_LOG_PRESSURE", "Log writes",
     "Commits wait for the transaction log to be hardened to disk.",
     "Check log disk latency and very chatty (row-by-row) commit patterns."),
    ("LOGBUFFER", "TRANSACTION_LOG_PRESSURE", "Log buffer", "Sessions wait for space in the log buffer.",
     "Check log disk throughput."),
    ("HADR_SYNC_COMMIT", "TRANSACTION_LOG_PRESSURE", "AG synchronous commit",
     "Commits wait for a synchronous Availability Group secondary to harden the log.",
     "Check AG send/redo queues and network latency to the secondary."),
    ("IO_COMPLETION", "IO_STORAGE_LATENCY", "Other I/O", "Non-data-page I/O (sorts, spills, backups).",
     "Check for tempdb spills in plans."),
    ("ASYNC_IO_COMPLETION", "IO_STORAGE_LATENCY", "Async I/O", "Long I/O such as backups or file growth.",
     "Usually backups; check if one was running."),
    ("RESOURCE_SEMAPHORE", "MEMORY_PRESSURE", "Memory grants",
     "Queries wait for a memory grant before they can start.",
     "Find queries with large grants (sorts/hashes with bad estimates)."),
    ("CMEMTHREAD", "MEMORY_PRESSURE", "Memory object contention", "Threads contend on a shared memory object.",
     "Often plan-cache churn from ad hoc SQL."),
    ("THREADPOOL", "CPU_SCHEDULER", "Worker thread starvation",
     "No worker threads are available: new requests cannot start. Serious.",
     "Usually caused by massive blocking or too much parallelism: check Live blocking first."),
    ("SOS_SCHEDULER_YIELD", "CPU_SCHEDULER", "CPU pressure",
     "Threads give up the CPU and wait to be scheduled again.",
     "Find top CPU queries in Query Store; look for scans and bad plans."),
    ("CXPACKET", "CPU_SCHEDULER", "Parallelism", "Parallel query threads waiting on each other.",
     "Normal in moderation; check MAXDOP / cost threshold and skewed parallel plans."),
    ("CXCONSUMER", "CPU_SCHEDULER", "Parallelism (consumer)", "Consumer threads of parallel queries waiting.",
     "Usually benign; look at CXPACKET instead."),
    ("CXSYNC_", "CPU_SCHEDULER", "Parallelism sync", "Parallel threads synchronising.", "See CXPACKET."),
    ("PAGELATCH_", None, "In-memory page contention",
     "Contention on pages already in memory: tempdb allocation pages, or a hot page in a user table "
     "(for example inserts all landing on the last page of an index). The wait type alone does not say which.",
     "Open the TempDB page: it checks live whether the contended pages are in tempdb (resource 2:x:x)."),
    ("ASYNC_NETWORK_IO", "CONNECTIVITY_PRESSURE", "Client not reading results",
     "SQL Server is waiting for the application to consume rows.",
     "The app is slow to fetch (row-by-row processing or huge result sets), rarely the network."),
    ("PRINT_ROLLBACK_PROGRESS", None, "KILL waiting for a rollback",
     "A KILL is waiting while the killed session rolls back its open work. Expected right after a KILL.",
     "Check progress with KILL <session> WITH STATUSONLY; nothing else to fix."),
    ("WAIT_ON_SYNC_STATISTICS_REFRESH", None, "Statistics update",
     "A query waited while SQL Server updated statistics before compiling its plan.",
     "Often seen after large data changes. AUTO_UPDATE_STATISTICS_ASYNC can avoid the wait (test first)."),
    ("MSQL_XP", None, "Extended stored procedure",
     "A session is running an extended stored procedure (xp_...), e.g. a backup or file tool.",
     "Usually a job or third-party backup; check which session runs it."),
    ("PREEMPTIVE_", None, "External calls", "Threads calling outside SQL Server (OS, linked servers, CLR).",
     "Check linked servers, xp_cmdshell, OLE automation."),
]

DOMAIN_LABEL = {
    "CPU_SCHEDULER": "CPU / Scheduler", "BLOCKING_WAIT_CHAIN": "Blocking / Wait chain",
    "IO_STORAGE_LATENCY": "I/O / Storage", "MEMORY_PRESSURE": "Memory pressure",
    "TEMPDB_PRESSURE": "TempDB pressure", "TRANSACTION_LOG_PRESSURE": "Transaction log",
    "CONNECTIVITY_PRESSURE": "Connectivity",
}


def classify_wait(wt: str) -> dict:
    for prefix, domain, cat, meaning, nxt in WAIT_MAP:
        if wt.startswith(prefix):
            return {"domain": domain, "category": cat, "meaning": meaning, "next": nxt}
    return {"domain": None, "category": "Other", "meaning": "Less common wait type.",
            "next": "Look it up before acting; it is rarely the main problem."}


LATENCY_RULES = {   # wait prefix -> (watch ms, hot ms, what a normal value looks like)
    "PAGEIOLATCH_": (20, 50, "under 20 ms per read is healthy for data files"),
    "WRITELOG": (5, 20, "under 5 ms per log write is healthy"),
    "IO_COMPLETION": (20, 50, "under 20 ms is healthy"),
}


def describe_load(category: str, wait_type: str, wait_ms: float, seconds: float | None, tasks: int | None,
                  avg_ms: float | None) -> dict:
    """Turn a wait delta into something a person can judge: how many sessions were stuck, for how long,
    and whether a user would notice. Percent-of-total alone misleads on a quiet server."""
    lat = next((v for k, v in LATENCY_RULES.items() if wait_type.startswith(k)), None)
    lat_level, lat_text = "OK", ""
    if lat and avg_ms is not None and (tasks or 0) >= 20:
        if avg_ms >= lat[1]:
            lat_level, lat_text = "HOT", f" {avg_ms:,.1f} ms per wait is slow ({lat[2]})."
        elif avg_ms >= lat[0]:
            lat_level, lat_text = "WATCH", f" {avg_ms:,.1f} ms per wait is borderline ({lat[2]})."
        else:
            lat_text = f" {avg_ms:,.1f} ms per wait is normal ({lat[2]})."
    if not seconds:
        return {"waiters": None, "level": "INFO", "verdict": "since startup",
                "text": f"{category}: {wait_ms / 1000:,.0f} s of waiting since SQL Server started"
                        + (f", {avg_ms:,.1f} ms per wait." if avg_ms is not None else ".") + lat_text,
                "short": f"{category}, since startup"}
    waiters = wait_ms / 1000 / seconds
    if waiters < 0.05:
        level, verdict = "OK", "background noise: no user would notice this"
    elif waiters < 0.5:
        level, verdict = "OK", "light: unlikely to be felt by users"
    elif waiters < 2:
        level, verdict = "WATCH", "noticeable: some requests are being slowed down"
    else:
        level, verdict = "HOT", "heavy: users are almost certainly feeling this"
    if wait_type.startswith("THREADPOOL") and wait_ms > 0:
        level, verdict = "HOT", "any THREADPOOL wait means new requests could not even start"
    order = {"OK": 0, "WATCH": 1, "HOT": 2}
    if order[lat_level] > order[level] and waiters >= 0.1:
        level = lat_level
    each = ("" if avg_ms is None else f", {avg_ms / 1000:,.1f} s each" if avg_ms >= 1000 else f", {avg_ms:,.1f} ms each")
    wtxt = "under 0.01" if waiters < 0.01 else f"{waiters:,.2f}"
    text = (f"{category}: on average {wtxt} session(s) were waiting at any moment "
            f"({wait_ms / 1000:,.1f} s of waiting in the last {seconds:,.0f} s, {tasks or 0:,} waits{each}). "
            f"That is {verdict}.{lat_text}")
    short = f"{wtxt} sessions waiting on {category.lower()} on average ({verdict.split(':')[0]})"
    return {"waiters": round(waiters, 3), "level": level, "verdict": verdict, "text": text, "short": short}


_wait_lock = threading.Lock()
_wait_prev: dict = {}
_wait_cache: dict = {}

WAIT_SQL = """
SELECT wait_type, waiting_tasks_count, wait_time_ms, signal_wait_time_ms
FROM sys.dm_os_wait_stats
WHERE wait_time_ms > 0;"""


def _raw_waits(inst=None) -> tuple[float, dict]:
    if live_source() == "demo":
        return time.time(), {w["wait_type"]: w for w in _fixture()["waits"]["snapshots"][1]}
    rows = _query(WAIT_SQL, inst=inst)
    return time.time(), {r["wait_type"]: r for r in rows}


def _shape(rows: dict, seconds: float | None) -> list[dict]:
    total = sum(r["wait_time_ms"] for r in rows.values()) or 1
    out = []
    for wt, r in rows.items():
        c = classify_wait(wt)
        out.append({
            "wait_type": wt, **c,
            "wait_ms": r["wait_time_ms"], "signal_ms": r["signal_wait_time_ms"],
            "tasks": r["waiting_tasks_count"],
            "pct": round(r["wait_time_ms"] / total * 100, 1),
            "avg_ms": round(r["wait_time_ms"] / r["waiting_tasks_count"], 1) if r["waiting_tasks_count"] else None,
            "ms_per_sec": round(r["wait_time_ms"] / seconds, 1) if seconds else None,
        })
    out.sort(key=lambda x: -x["wait_ms"])
    return out


def get_waits(top: int = 15, inst: dict | None = None) -> dict:
    """Delta since the previous call for this instance (min 5s apart) plus cumulative-since-startup."""
    k = _key(inst)
    with _wait_lock:
        now = time.time()
        cached = _wait_cache.get(k)
        if cached and now - cached["_t"] < 5:
            return {x: v for x, v in cached.items() if x != "_t"}
        t, cur = _raw_waits(inst)
        cur = {w: v for w, v in cur.items() if w not in BENIGN}
        prev = _wait_prev.get(k)
        if live_source() == "demo":   # deterministic 60-second delta between the two demo snapshots
            first = {w["wait_type"]: w for w in _fixture()["waits"]["snapshots"][0] if w["wait_type"] not in BENIGN}
            cur = {w["wait_type"]: w for w in _fixture()["waits"]["snapshots"][1] if w["wait_type"] not in BENIGN}
            prev = {"t": t - 60, "rows": first}
        delta_rows, seconds = {}, None
        if prev:
            seconds = max(t - prev["t"], 1)
            for wt, r in cur.items():
                p = prev["rows"].get(wt)
                d_ms = r["wait_time_ms"] - (p["wait_time_ms"] if p else 0)
                if d_ms > 0:
                    delta_rows[wt] = {
                        "wait_time_ms": d_ms,
                        "signal_wait_time_ms": r["signal_wait_time_ms"] - (p["signal_wait_time_ms"] if p else 0),
                        "waiting_tasks_count": max(r["waiting_tasks_count"] - (p["waiting_tasks_count"] if p else 0), 0),
                    }
        _wait_prev[k] = {"t": t, "rows": cur}
        delta = _shape(delta_rows, seconds)[:top] if delta_rows else []
        cumulative = _shape(cur, None)[:top]
        basis = delta if delta else cumulative
        by_domain: dict = {}
        for w in basis:
            if w["domain"]:
                by_domain[w["domain"]] = round(by_domain.get(w["domain"], 0) + w["pct"], 1)
        domain_load: dict = {}
        if delta_rows and seconds:
            full = _shape(delta_rows, seconds)
            for w in full:
                w.update({k: v for k, v in describe_load(w["category"], w["wait_type"], w["wait_ms"], seconds,
                                                         w["tasks"], w["avg_ms"]).items() if k != "short"})
            for dom in DOMAIN_LABEL:
                ws = [w for w in full if w["domain"] == dom]
                if not ws:
                    continue
                tot = sum(w["wait_ms"] for w in ws)
                tasks = sum(w["tasks"] for w in ws)
                tw = ws[0]
                d = describe_load(DOMAIN_LABEL[dom] if len(ws) > 1 else tw["category"], tw["wait_type"], tot,
                                  seconds, tasks, round(tot / tasks, 1) if tasks else None)
                if tw["level"] == "HOT" and d["level"] != "HOT" and tw.get("waiters", 0) >= 0.1:
                    d["level"] = "HOT"
                domain_load[dom] = {**d, "wait_ms": tot, "tasks": tasks, "top_wait": tw["wait_type"],
                                    "top_category": tw["category"], "pct": round(sum(w["pct"] for w in ws), 1)}
            delta = full[:top]
        sig_total = sum(r["signal_wait_time_ms"] for r in (delta_rows or cur).values())
        wait_total = sum(r["wait_time_ms"] for r in (delta_rows or cur).values()) or 1
        result = {
            "source": live_source(),
            "interval_sec": round(seconds, 1) if seconds else None,
            "mode": "delta" if delta else "since_startup",
            "delta": delta, "cumulative": cumulative, "domain_share_pct": by_domain, "domain_load": domain_load,
            "signal_wait_pct": round(sig_total / wait_total * 100, 1),
            "note": ("Waits that accumulated since the previous refresh." if delta else
                     "First reading: cumulative since SQL Server started. Refresh to see what is happening now."),
        }
        if result["signal_wait_pct"] >= 25 and wait_total > 1000:
            result["cpu_hint"] = (f"Signal waits are {result['signal_wait_pct']}% of all waits: threads are waiting "
                                  f"for CPU after their resource is ready, a sign of CPU pressure.")
        _wait_cache[k] = {**result, "_t": now}
        return result


# =========================================================================
# LONG-RUNNING QUERIES (+ live plan interpretation)
# =========================================================================
LONG_SQL = """
SELECT r.session_id, r.request_id, r.start_time,
       DATEDIFF(SECOND, r.start_time, SYSDATETIME()) AS elapsed_sec,
       r.status, r.command, r.wait_type, r.wait_time AS wait_ms, r.last_wait_type,
       r.blocking_session_id, r.cpu_time AS cpu_ms, r.logical_reads, r.reads, r.writes,
       r.granted_query_memory * 8 AS granted_kb, r.dop, r.percent_complete,
       DB_NAME(r.database_id) AS database_name, s.login_name, s.host_name, s.program_name,
       SUBSTRING(t.text, r.statement_start_offset / 2 + 1,
                 (CASE r.statement_end_offset WHEN -1 THEN DATALENGTH(t.text)
                       ELSE r.statement_end_offset END - r.statement_start_offset) / 2 + 1) AS statement_text,
       OBJECT_NAME(t.objectid, t.dbid) AS object_name,
       CONVERT(varchar(20), r.query_hash, 1) AS query_hash
FROM sys.dm_exec_requests AS r
JOIN sys.dm_exec_sessions AS s ON s.session_id = r.session_id
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) AS t
WHERE s.is_user_process = 1
  AND r.session_id <> @@SPID
  AND ISNULL(s.program_name, N'') NOT LIKE N'SQL-IT-Tech BlockWatch MCP%'
  AND ISNULL(r.wait_type, N'') NOT IN (N'WAITFOR', N'BROKER_RECEIVE_WAITFOR', N'SP_SERVER_DIAGNOSTICS_SLEEP')
  AND DATEDIFF(SECOND, r.start_time, SYSDATETIME()) >= ?
ORDER BY elapsed_sec DESC;"""


def get_long_running(min_seconds: int = 30, inst: dict | None = None) -> dict:
    if live_source() == "demo":
        rows = _fixture()["long_running"]
    else:
        rows = _query(LONG_SQL, int(min_seconds), inst=inst)
    for r in rows:
        r["statement_text"] = (r.get("statement_text") or "").strip()
        hints = []
        if r.get("blocking_session_id"):
            hints.append(f"Blocked by session {r['blocking_session_id']}: the time is waiting, not work.")
        elif r.get("wait_type"):
            c = classify_wait(r["wait_type"])
            hints.append(f"Waiting on {r['wait_type']} ({c['category']}): {c['meaning']}")
        if r.get("cpu_ms") and r.get("elapsed_sec") and r["cpu_ms"] / 1000 >= r["elapsed_sec"] * 0.8:
            hints.append("Mostly burning CPU: the plan is doing a lot of work.")
        if (r.get("logical_reads") or 0) >= 1_000_000:
            hints.append(f"{r['logical_reads']:,} logical reads so far: likely scanning large tables.")
        r["hints"] = hints
    return {"source": live_source(), "min_seconds": min_seconds, "queries": rows}


def get_live_plan(session_id: int, inst: dict | None = None) -> dict:
    """Live plan with runtime counters when available, else the cached statement plan."""
    if live_source() == "demo":
        xml = DEMO_PLAN.read_text(encoding="utf-8")
        return {"source": "demo", "session_id": session_id, "plan_kind": "live query statistics (demo)",
                "plan_xml": xml, "analysis": plan_analyzer.analyze(xml, "live")}
    kind, xml = None, None
    try:
        r = _query("SELECT CAST(query_plan AS nvarchar(max)) AS q FROM sys.dm_exec_query_statistics_xml(?);",
                   int(session_id), inst=inst)
        if r and r[0]["q"]:
            kind, xml = "live query statistics (actual rows so far)", r[0]["q"]
    except Exception:
        pass
    if not xml:
        r = _query("""SELECT p.query_plan AS q FROM sys.dm_exec_requests AS r
                      CROSS APPLY sys.dm_exec_text_query_plan(r.plan_handle, r.statement_start_offset,
                                                              r.statement_end_offset) AS p
                      WHERE r.session_id = ?;""", int(session_id), inst=inst)
        if r and r[0]["q"]:
            kind, xml = "cached estimated plan for the running statement", r[0]["q"]
    if not xml:
        return {"source": "sql", "session_id": session_id, "found": False,
                "message": "No plan is available: the request may have finished."}
    return {"source": "sql", "session_id": session_id, "found": True, "plan_kind": kind,
            "plan_xml": xml, "analysis": plan_analyzer.analyze(xml, "live")}


# =========================================================================
# DEADLOCKS (system_health)
# =========================================================================
DEADLOCK_FILE_SQL = """
SELECT TOP (?) ts, CAST(dl AS nvarchar(max)) AS deadlock_xml
FROM (
    SELECT ed.value('(event/@timestamp)[1]', 'datetime2(3)') AS ts,
           ed.query('(event/data/value/deadlock)[1]') AS dl
    FROM (SELECT CONVERT(xml, event_data) AS ed
          FROM sys.fn_xe_file_target_read_file(N'system_health*.xel', NULL, NULL, NULL)
          WHERE object_name = N'xml_deadlock_report') AS f
) AS x
WHERE ts >= DATEADD(HOUR, -?, SYSUTCDATETIME())
ORDER BY ts DESC;"""

DEADLOCK_RING_SQL = """
SELECT CAST(t.target_data AS nvarchar(max)) AS target_data
FROM sys.dm_xe_session_targets AS t
JOIN sys.dm_xe_sessions AS s ON s.address = t.event_session_address
WHERE s.name = N'system_health' AND t.target_name = N'ring_buffer';"""

_dl_cache: dict = {}


def parse_deadlock(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    dl = root if root.tag == "deadlock" else root.find(".//deadlock")
    if dl is None:
        return {"ok": False}
    victims = {v.get("id") for v in dl.findall("./victim-list/victimProcess")}
    procs = {}
    for p in dl.findall("./process-list/process"):
        frames = [f for f in p.findall("./executionStack/frame")]
        # system_health writes "unknown" when the statement text is no longer cached: use the input buffer then
        stmt = next(((f.text or "").strip() for f in frames
                     if (f.text or "").strip() and (f.text or "").strip().lower() != "unknown"), None)
        proc_name = next((f.get("procname") for f in frames
                          if f.get("procname") and f.get("procname") != "adhoc" and f.get("procname") != "unknown"), None)
        procs[p.get("id")] = {
            "id": p.get("id"), "spid": p.get("spid"), "victim": p.get("id") in victims,
            "login": p.get("loginname"), "host": p.get("hostname"), "app": p.get("clientapp"),
            "database": p.get("currentdbname"), "isolation": p.get("isolationlevel"),
            "lock_mode": p.get("lockMode"), "wait_resource": p.get("waitresource"),
            "wait_ms": p.get("waittime"), "transaction": p.get("transactionname"),
            "statement": stmt, "procedure": proc_name,
            "input_buffer": (p.findtext("inputbuf") or "").strip(),
            "priority": p.get("priority"), "log_used": p.get("logused"), "owner_id": p.get("ownerId"),
            "xdes": p.get("XDES"), "batch_id": p.get("sbid"), "ecid": p.get("ecid"),
            "trancount": p.get("trancount"), "status": p.get("status"),
            "last_tran_started": p.get("lasttranstarted"),
        }
        if not stmt and procs[p.get("id")]["input_buffer"]:
            procs[p.get("id")]["statement"] = procs[p.get("id")]["input_buffer"]
    resources = []
    rl = dl.find("./resource-list")
    for r in (list(rl) if rl is not None else []):
        res = {"type": r.tag, "id": r.get("id"), "object": r.get("objectname"), "index": r.get("indexname"),
               "mode": r.get("mode"), "attrs": {k: v for k, v in r.attrib.items()
                                                if k not in ("id", "objectname", "indexname", "mode")},
               "owners": [(o.get("id"), o.get("mode")) for o in r.findall("./owner-list/owner")],
               "waiters": [(w.get("id"), w.get("mode")) for w in r.findall("./waiter-list/waiter")]}
        resources.append(res)

    def who(pid):
        p = procs.get(pid, {})
        return f"session {p.get('spid', '?')}" + (" (victim)" if p.get("victim") else "")

    story = []
    for r in resources:
        for oid, om in r["owners"]:
            for wid, wm in r["waiters"]:
                story.append(f"{who(oid)} held a {om} lock on {r['object'] or r['type']}"
                             + (f" ({r['index']})" if r['index'] else "") + f" that {who(wid)} needed as {wm}.")
    vict = [p for p in procs.values() if p["victim"]]
    modes = {m for r in resources for _, m in r["owners"] + r["waiters"]}
    reader_writer = bool({"S", "RangeS-S", "IS"} & modes) and bool({"X", "U", "IX", "RangeI-N"} & modes)
    advice = ["Make every code path touch these tables in the same order.",
              "Keep the transactions short; do not hold locks while doing other work.",
              "Index the WHERE/JOIN columns of these statements so fewer rows (and locks) are touched.",
              "Make sure the application retries error 1205 automatically."]
    if reader_writer:
        advice.insert(2, "A reader is involved: READ_COMMITTED_SNAPSHOT would stop readers taking shared locks "
                         "(test first: it adds tempdb version store load).")
    if any((p["isolation"] or "").startswith("serializable") for p in procs.values()):
        advice.insert(0, "A session ran SERIALIZABLE (often the default for TransactionScope / some ORMs): "
                         "range locks make deadlocks far more likely. Use READ COMMITTED unless it is truly needed.")
    summary = (f"{len(procs)} sessions deadlocked over {len(resources)} resource(s). SQL Server chose "
               + (", ".join(f"session {v['spid']}" for v in vict) or "a victim")
               + " as the victim and rolled its transaction back (error 1205).")
    # graph for the in-console viewer: the same nodes and edges SSMS draws from the .xdl
    graph = {"processes": [{"id": k, **{x: v.get(x) for x in ("spid", "victim", "priority", "log_used", "owner_id",
                                                             "xdes", "batch_id", "ecid", "login", "statement",
                                                             "lock_mode", "wait_ms")}} for k, v in procs.items()],
             "resources": [{"key": f"r{i}", "type": r["type"], "object": r["object"], "index": r["index"],
                            "attrs": r["attrs"]} for i, r in enumerate(resources)],
             "edges": [e for i, r in enumerate(resources) for e in
                       [{"kind": "owner", "resource": f"r{i}", "process": o, "mode": m} for o, m in r["owners"]] +
                       [{"kind": "request", "resource": f"r{i}", "process": w, "mode": m} for w, m in r["waiters"]]
                       if e["process"] in procs]}
    return {"ok": True, "summary": summary, "story": story, "processes": list(procs.values()), "graph": graph,
            "resources": [{**{k: v for k, v in r.items() if k != "attrs"}, "owners": [who(o) + " " + m for o, m in r["owners"]],
                           "waiters": [who(w) + " " + m for w, m in r["waiters"]]} for r in resources],
            "advice": advice, "reader_writer": reader_writer}


def get_deadlocks(hours: int = 24, top: int = 20, inst: dict | None = None) -> dict:
    key = (_key(inst), hours, top)
    hit = _dl_cache.get(key)
    if hit and time.time() - hit[0] < 120:   # reading system_health files is not free: cache 2 minutes
        return hit[1]
    items, method = [], None
    if live_source() == "demo":
        fx = _fixture()["deadlocks"]
        xml = DEMO_XDL.read_text(encoding="utf-8")
        items = [{"timestamp_utc": t, "xml": xml} for t in fx["timestamps"]]
        method = "demo"
    else:
        try:
            rows = _query(DEADLOCK_FILE_SQL, int(top), int(hours), inst=inst)
            items = [{"timestamp_utc": r["ts"], "xml": r["deadlock_xml"]} for r in rows]
            method = "system_health event file"
        except Exception:
            rows = _query(DEADLOCK_RING_SQL, inst=inst)
            method = "system_health ring buffer"
            for r in rows:
                rb = ET.fromstring(r["target_data"])
                for ev in rb.findall("./event[@name='xml_deadlock_report']"):
                    dl = ev.find(".//deadlock")
                    if dl is not None:
                        items.append({"timestamp_utc": (ev.get("timestamp") or "").replace("T", " ").rstrip("Z"),
                                      "xml": ET.tostring(dl, encoding="unicode")})
            items = sorted(items, key=lambda x: x["timestamp_utc"] or "", reverse=True)[:top]
    out = []
    for i, it in enumerate(items):
        try:
            parsed = parse_deadlock(it["xml"])
        except ET.ParseError:
            parsed = {"ok": False}
        out.append({"index": i, "timestamp_utc": it["timestamp_utc"], **parsed})
    result = {"source": live_source(), "method": method, "hours": hours, "deadlocks": out}
    _dl_cache[key] = (time.time(), result)
    _dl_cache[("xml", _key(inst), hours, top)] = (time.time(), [it["xml"] for it in items])
    return result


def get_deadlock_xml(index: int, hours: int = 24, top: int = 20, inst: dict | None = None) -> str | None:
    get_deadlocks(hours, top, inst)
    xmls = _dl_cache.get(("xml", _key(inst), hours, top), (0, []))[1]
    return xmls[index] if 0 <= index < len(xmls) else None


# =========================================================================
# QUERY STORE
# =========================================================================
def qs_databases(inst: dict | None = None) -> list[str]:
    if live_source() == "demo":
        return _fixture()["query_store"]["databases"]
    rows = _query("""SELECT name FROM sys.databases
                     WHERE is_query_store_on = 1 AND state_desc = 'ONLINE' AND database_id > 4
                     ORDER BY name;""", inst=inst)
    return [r["name"] for r in rows]


def _qdb(name: str, inst: dict | None = None) -> str:
    if name not in qs_databases(inst):
        raise ValueError(f"Query Store is not enabled (or the database does not exist): {name}")
    return "[" + name.replace("]", "]]") + "]"


QS_PLANS_SQL = """
WITH top_q AS (
    SELECT TOP (?) p.query_id
    FROM {d}.sys.query_store_plan AS p
    JOIN {d}.sys.query_store_runtime_stats AS rs ON rs.plan_id = p.plan_id
    JOIN {d}.sys.query_store_runtime_stats_interval AS i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
    WHERE i.start_time >= DATEADD(HOUR, -?, SYSUTCDATETIME())
    GROUP BY p.query_id
    ORDER BY SUM(rs.avg_duration * rs.count_executions) DESC
)
SELECT q.query_id, p.plan_id, p.is_forced_plan, OBJECT_NAME(q.object_id, DB_ID(?)) AS object_name,
       LEFT(qt.query_sql_text, 4000) AS query_text,
       SUM(rs.count_executions) AS executions,
       SUM(rs.avg_duration * rs.count_executions) / 1000.0 AS total_duration_ms,
       SUM(rs.avg_duration * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS avg_duration_ms,
       MIN(rs.min_duration) / 1000.0 AS min_duration_ms,
       MAX(rs.max_duration) / 1000.0 AS max_duration_ms,
       SUM(rs.avg_cpu_time * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) / 1000.0 AS avg_cpu_ms,
       SUM(rs.avg_logical_io_reads * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) AS avg_logical_reads,
       SUM(rs.avg_rowcount * rs.count_executions) / NULLIF(SUM(rs.count_executions), 0) AS avg_rows,
       CONVERT(datetime2(0), SWITCHOFFSET(MAX(rs.last_execution_time), '+00:00')) AS last_execution_utc
FROM top_q
JOIN {d}.sys.query_store_query AS q ON q.query_id = top_q.query_id
JOIN {d}.sys.query_store_query_text AS qt ON qt.query_text_id = q.query_text_id
JOIN {d}.sys.query_store_plan AS p ON p.query_id = q.query_id
JOIN {d}.sys.query_store_runtime_stats AS rs ON rs.plan_id = p.plan_id
JOIN {d}.sys.query_store_runtime_stats_interval AS i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
WHERE i.start_time >= DATEADD(HOUR, -?, SYSUTCDATETIME())
GROUP BY q.query_id, p.plan_id, p.is_forced_plan, q.object_id, qt.query_sql_text;"""


def qs_top(database: str, hours: int = 24, top: int = 25, inst: dict | None = None) -> dict:
    if live_source() == "demo":
        rows = _fixture()["query_store"]["plans"]
    else:
        rows = _query(QS_PLANS_SQL.format(d=_qdb(database, inst)), int(top), int(hours), database, int(hours), inst=inst)
    queries: dict = {}
    for r in rows:
        q = queries.setdefault(r["query_id"], {
            "query_id": r["query_id"], "object_name": r.get("object_name"), "query_text": r.get("query_text"),
            "plans": [], "executions": 0, "total_duration_ms": 0.0})
        q["plans"].append({k: r.get(k) for k in ("plan_id", "is_forced_plan", "executions", "avg_duration_ms",
                                                 "min_duration_ms", "max_duration_ms", "avg_cpu_ms",
                                                 "avg_logical_reads", "avg_rows", "last_execution_utc")})
        q["executions"] += r.get("executions") or 0
        q["total_duration_ms"] += r.get("total_duration_ms") or 0
    out = []
    for q in queries.values():
        q["plans"].sort(key=lambda p: p["avg_duration_ms"] or 0)
        avgs = [p["avg_duration_ms"] for p in q["plans"] if p["avg_duration_ms"]]
        q["plan_count"] = len(q["plans"])
        q["avg_duration_ms"] = q["total_duration_ms"] / q["executions"] if q["executions"] else None
        q["best_plan_ms"] = min(avgs) if avgs else None
        q["worst_plan_ms"] = max(avgs) if avgs else None
        q["plan_ratio"] = round(max(avgs) / min(avgs), 1) if len(avgs) > 1 and min(avgs) > 0 else None
        spread = max(((p["max_duration_ms"] or 0) / p["avg_duration_ms"]) for p in q["plans"]
                     if p["avg_duration_ms"]) if avgs else None
        q["max_to_avg"] = round(spread, 1) if spread else None
        flags = []
        if q["plan_count"] > 1 and (q["plan_ratio"] or 0) >= 3:
            flags.append({"type": "PARAMETER_SNIFFING_SUSPECT", "severity": "HIGH",
                          "text": f"{q['plan_count']} plans; the worst averages {q['plan_ratio']}x slower than the best. "
                                  f"Different compiled parameter values likely produced different plans.",
                          "start_here": "Open the best and worst plans and compare their compiled parameter values "
                                        "and row estimates. Plan forcing is a decision for a senior DBA."})
        elif q["plan_count"] > 1:
            flags.append({"type": "MULTIPLE_PLANS", "severity": "LOW",
                          "text": f"{q['plan_count']} plans with similar performance.", "start_here": "Usually fine."})
        if (q["max_to_avg"] or 0) >= 10 and q["executions"] >= 5:
            flags.append({"type": "UNSTABLE_DURATION", "severity": "MEDIUM",
                          "text": f"The slowest run took {q['max_to_avg']}x longer than average on the same plan: "
                                  f"data skew, parameter values or blocking.",
                          "start_here": "Check whether some parameter values return far more rows than others."})
        if any(p["is_forced_plan"] for p in q["plans"]):
            flags.append({"type": "FORCED_PLAN", "severity": "INFO", "text": "A plan is forced in Query Store.",
                          "start_here": "Confirm the forced plan is still the best one."})
        q["flags"] = flags
        out.append(q)
    out.sort(key=lambda q: -q["total_duration_ms"])
    return {"source": live_source(), "database": database, "hours": hours, "queries": out,
            "sniffing_suspects": [q["query_id"] for q in out
                                  if any(f["type"] == "PARAMETER_SNIFFING_SUSPECT" for f in q["flags"])]}


def qs_plan(database: str, plan_id: int, inst: dict | None = None) -> dict:
    if live_source() == "demo":
        xml = DEMO_PLAN.read_text(encoding="utf-8")
    else:
        r = _query(f"SELECT CAST(query_plan AS nvarchar(max)) AS q FROM {_qdb(database, inst)}.sys.query_store_plan "
                   f"WHERE plan_id = ?;", int(plan_id), inst=inst)
        xml = r[0]["q"] if r else None
    if not xml:
        return {"found": False, "message": f"Plan {plan_id} not found."}
    return {"found": True, "database": database, "plan_id": plan_id, "plan_xml": xml,
            "analysis": plan_analyzer.analyze(xml, "query_store")}


# =========================================================================
# OVERVIEW: the seven domains lit from live signals
# =========================================================================
CAUSAL_TOPOLOGY = [
    ("CPU_SCHEDULER", "IO_STORAGE_LATENCY", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "IO_STORAGE_LATENCY", "CERTIFIED_CAUSAL"),
    ("CPU_SCHEDULER", "MEMORY_PRESSURE", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "MEMORY_PRESSURE", "CERTIFIED_CAUSAL"),
    ("CPU_SCHEDULER", "TEMPDB_PRESSURE", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "TEMPDB_PRESSURE", "CERTIFIED_CAUSAL"),
    ("IO_STORAGE_LATENCY", "TEMPDB_PRESSURE", "REFERENCE_ONLY"),
]


def overview(blocking_snapshot: dict | None, waits: dict, long_q: dict, deadlocks: dict) -> dict:
    share = waits.get("domain_share_pct", {})
    signals: dict = {k: [] for k in DOMAIN_LABEL}
    level: dict = {k: None for k in DOMAIN_LABEL}

    def bump(dom, lvl, why):
        order = {None: 0, "WATCH": 1, "HOT": 2}
        if order[lvl] > order[level[dom]]:
            level[dom] = lvl
        signals[dom].append(why)

    load = waits.get("domain_load") or {}
    for dom, L in load.items():
        if L["level"] in ("WATCH", "HOT"):
            bump(dom, L["level"], f"{L['short']} · {L['pct']}% of all waiting")
    if blocking_snapshot and blocking_snapshot.get("blocking_detected"):
        sev = max((c["severity"] for c in blocking_snapshot["chains"]), key=lambda s: {"LOW": 1, "MEDIUM": 2, "HIGH": 3}[s])
        bump("BLOCKING_WAIT_CHAIN", "HOT" if sev in ("HIGH", "MEDIUM") else "WATCH",
             f"{blocking_snapshot['sessions_blocked_total']} session(s) blocked now")
    recent_dl = [d for d in deadlocks.get("deadlocks", [])]
    if recent_dl:
        bump("BLOCKING_WAIT_CHAIN", "WATCH", f"{len(recent_dl)} deadlock(s) in the last {deadlocks.get('hours')}h")
    if waits.get("cpu_hint"):
        bump("CPU_SCHEDULER", "WATCH", "high signal-wait share")
    for q in long_q.get("queries", []):
        if q.get("wait_type"):
            dom = classify_wait(q["wait_type"])["domain"]
            if dom:
                bump(dom, "WATCH", f"long-running session {q['session_id']} waiting on {q['wait_type']}")

    has_delta = waits.get("mode") == "delta"
    domains = [{"key": k, "label": DOMAIN_LABEL[k], "level": level[k], "signals": signals[k],
                "data": has_delta or bool(level[k])} for k in DOMAIN_LABEL]
    lit = {k for k, v in level.items() if v}
    edges = [{"from": a, "to": b, "classification": c, "active": a in lit and b in lit,
              "leads": c == "CERTIFIED_CAUSAL" and a in lit and b in lit and
              {"WATCH": 1, "HOT": 2}[level[a]] >= {"WATCH": 1, "HOT": 2}[level[b]]}
             for a, b, c in CAUSAL_TOPOLOGY]
    hints = []
    for e in edges:
        if e["active"] and e["classification"] == "CERTIFIED_CAUSAL":
            hints.append(f"Live: {DOMAIN_LABEL[e['from']]} and {DOMAIN_LABEL[e['to']]} are both elevated. In the "
                         f"certified topology {DOMAIN_LABEL[e['from']].lower()} can cause "
                         f"{DOMAIN_LABEL[e['to']].lower()}: look there first.")
    busiest = None
    if load:
        dom, L = max(load.items(), key=lambda kv: kv[1]["wait_ms"])
        busiest = {"domain": dom, "label": DOMAIN_LABEL[dom], "level": L["level"], "text": L["text"],
                   "summary": (f"Busiest area: {DOMAIN_LABEL[dom]}, {L['pct']}% of all waiting, but that is only "
                               f"{'under 0.01' if L['waiters'] < 0.01 else format(L['waiters'], ',.2f')} session(s) waiting on average: {L['verdict']}."
                               if L["level"] == "OK" else
                               f"Busiest area: {DOMAIN_LABEL[dom]}. {L['text']}")}
    for d in domains:
        L = load.get(d["key"])
        d["load"] = L["text"] if L else None
        d["waiters"] = L["waiters"] if L else (0 if has_delta else None)
    return {"domains": domains, "edges": edges, "hints": hints, "wait_baseline": has_delta, "busiest": busiest,
            "note": ("Live signals, not an arbitration verdict. Use Incident analysis for a root cause." if has_delta else
                     "NO DATA = no wait-statistics baseline yet (first reading). It refreshes into live deltas; "
                     "missing data is never shown as healthy.")}
