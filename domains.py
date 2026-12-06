"""
SQL-IT-Tech RCA Command Center - one page per RCA domain (v0.6)

CPU / Scheduler, I/O / Storage, Memory pressure, TempDB pressure, Transaction log and
Connectivity each get a read-only page: status with the reason, plain-English tiles with
what "normal" looks like, the waits that belong to the domain (described as sessions
waiting, not just percentages), the top contributors, and where to look next.
(Blocking / Wait chain has its own page: Who is blocking.)

Every query is read-only DMV access. A query that fails (permissions, older version) is
reported on the page instead of breaking it; missing data is never shown as healthy.
"""
from __future__ import annotations

import threading
import time

import live_health
import scope as scope_mod
from live_health import DOMAIN_LABEL

SLUGS = {"cpu": "CPU_SCHEDULER", "blocking": "BLOCKING_WAIT_CHAIN", "io": "IO_STORAGE_LATENCY",
         "memory": "MEMORY_PRESSURE", "tempdb": "TEMPDB_PRESSURE", "log": "TRANSACTION_LOG_PRESSURE",
         "connectivity": "CONNECTIVITY_PRESSURE"}
SLUG_OF = {v: k for k, v in SLUGS.items()}
ORDER = {"OK": 0, "INFO": 0, "WATCH": 1, "HOT": 2}

MEANING = {
    "cpu": "Is SQL Server short of CPU? Threads that are ready to run but waiting for a CPU, parallel queries "
           "waiting on each other, and worker threads running out.",
    "io": "Is storage slow? How long SQL Server waits for each read and write on every database file, "
          "and which files are busiest.",
    "memory": "Is SQL Server short of memory? Queries waiting for a memory grant, how long pages stay in the "
              "buffer pool, and whether Windows is low on memory.",
    "tempdb": "Is tempdb under pressure? Space used by temp tables, sorts/hashes and the version store, "
              "allocation-page contention, and how tempdb's files are laid out.",
    "log": "Is the transaction log a bottleneck? Log write latency, how full each log is and why it cannot "
           "be reused, and virtual log file (VLF) counts.",
    "connectivity": "Are connections the problem? Applications slow to read results (ASYNC_NETWORK_IO), "
                    "worker threads running out, and who is connected.",
}

# ------------------------------------------------------------------ deltas between page loads
_prev: dict = {}
_lock = threading.Lock()


def _delta(name: str, inst, rows: dict) -> tuple[float | None, dict | None]:
    """Remember this sample; return (seconds since the previous one, previous rows)."""
    k = (name, live_health._key(inst))
    with _lock:
        now = time.time()
        p = _prev.get(k)
        _prev[k] = {"t": now, "rows": rows}
    if not p or now - p["t"] < 3:
        return None, None
    return now - p["t"], p["rows"]


def _q(name: str, sql: str, inst, errors: list, *params) -> list[dict]:
    if live_health.live_source() == "demo":
        return [dict(r) for r in DEMO.get(name, [])]
    try:
        return live_health._query(sql, *params, inst=inst)
    except Exception as exc:  # keep the page; say what could not be read
        errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:200]}")
        return []


def _tile(label, value, sub="", level="INFO"):
    return {"label": label, "value": value, "sub": sub, "level": level}


def _n(x, d=0):
    try:
        return f"{float(x):,.{d}f}"
    except (TypeError, ValueError):
        return "-"


def _domain_waits(dom: str, inst) -> tuple[list[dict], str]:
    w = live_health.get_waits(40, inst)
    rows = [x for x in (w["delta"] or []) if x["domain"] == dom]
    if w["mode"] == "delta":
        note = (f"Waits in the last {w['interval_sec']:.0f} s. 'Sessions waiting on average' is the number that "
                f"matters: under 0.5 nobody notices, over 2 users feel it.")
        out = [{"wait_type": x["wait_type"], "category": x["category"], "level": x.get("level", "INFO"),
                "text": x.get("text") or x["meaning"], "next": x["next"]} for x in rows]
        if not out:
            out = []
            note = f"No waits in this domain in the last {w['interval_sec']:.0f} s. " + note
        return out, note
    rows = [x for x in w["cumulative"] if x["domain"] == dom]
    return ([{"wait_type": x["wait_type"], "category": x["category"], "level": "INFO",
              "text": live_health.describe_load(x["category"], x["wait_type"], x["wait_ms"], None, x["tasks"],
                                                x["avg_ms"])["text"], "next": x["next"]} for x in rows],
            "First reading: these are totals since SQL Server started. Reload in a few seconds for live numbers.")


# ================================================================== CPU / Scheduler
CPU_HISTORY_SQL = """
SELECT TOP (30)
       CONVERT(varchar(19), DATEADD(MILLISECOND, -(i.ms_ticks - x.[timestamp]), SYSUTCDATETIME()), 120) AS sample_utc,
       x.record.value('(./Record/SchedulerMonitorEvent/SystemHealth/ProcessUtilization)[1]', 'int') AS sql_cpu,
       100 - x.record.value('(./Record/SchedulerMonitorEvent/SystemHealth/SystemIdle)[1]', 'int')
           - x.record.value('(./Record/SchedulerMonitorEvent/SystemHealth/ProcessUtilization)[1]', 'int') AS other_cpu
FROM (SELECT [timestamp], CONVERT(xml, record) AS record
      FROM sys.dm_os_ring_buffers
      WHERE ring_buffer_type = N'RING_BUFFER_SCHEDULER_MONITOR' AND record LIKE N'%<SystemHealth>%') AS x
CROSS JOIN sys.dm_os_sys_info AS i
ORDER BY x.[timestamp] DESC;"""

SCHED_SQL = """
SELECT COUNT(*) AS schedulers, SUM(s.runnable_tasks_count) AS runnable, SUM(s.current_tasks_count) AS tasks,
       SUM(s.current_workers_count) AS workers, SUM(s.active_workers_count) AS active_workers,
       SUM(s.work_queue_count) AS work_queue, MAX(i.max_workers_count) AS max_workers, MAX(i.cpu_count) AS cpu_count,
       MAX(i.hyperthread_ratio) AS ht_ratio
FROM sys.dm_os_schedulers AS s CROSS JOIN sys.dm_os_sys_info AS i
WHERE s.status = N'VISIBLE ONLINE';"""

CONFIG_SQL = """
SELECT name, CONVERT(int, value_in_use) AS value
FROM sys.configurations
WHERE name IN (N'max degree of parallelism', N'cost threshold for parallelism', N'max server memory (MB)',
               N'min server memory (MB)', N'max worker threads');"""

TOP_CPU_SQL = """
SELECT TOP (60) DB_NAME(t.dbid) AS database_name, OBJECT_NAME(t.objectid, t.dbid) AS object_name,
       qs.execution_count, qs.total_worker_time / 1000 AS total_cpu_ms,
       qs.total_worker_time / NULLIF(qs.execution_count, 0) / 1000 AS avg_cpu_ms,
       qs.total_logical_reads / NULLIF(qs.execution_count, 0) AS avg_reads,
       CONVERT(varchar(19), qs.last_execution_time, 120) AS last_run,
       LEFT(SUBSTRING(t.text, qs.statement_start_offset / 2 + 1,
            (CASE qs.statement_end_offset WHEN -1 THEN DATALENGTH(t.text) ELSE qs.statement_end_offset END
             - qs.statement_start_offset) / 2 + 1), 300) AS statement
FROM sys.dm_exec_query_stats AS qs
CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) AS t
WHERE qs.last_execution_time >= DATEADD(HOUR, -1, GETDATE())
ORDER BY qs.total_worker_time DESC;"""


def _config(inst, errors) -> dict:
    return {r["name"]: r["value"] for r in _q("config", CONFIG_SQL, inst, errors)}


def cpu(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    hist = _q("cpu_history", CPU_HISTORY_SQL, inst, errors)
    sch = (_q("schedulers", SCHED_SQL, inst, errors) or [{}])[0]
    cfg = _config(inst, errors)
    if hist:
        now, avg10 = hist[0], sum(h["sql_cpu"] or 0 for h in hist[:10]) / min(10, len(hist))
        lvl = "HOT" if avg10 >= 85 else "WATCH" if avg10 >= 60 else "OK"
        tiles.append(_tile("SQL Server CPU", f"{now['sql_cpu']}%", f"last 10 min average {avg10:.0f}% · other processes "
                           f"{now['other_cpu']}%", lvl))
        if (now["other_cpu"] or 0) >= 30:
            findings.append({"severity": "MEDIUM", "text": f"Other processes are using {now['other_cpu']}% CPU on this "
                             "server: something outside SQL Server (antivirus, another app, a backup agent) "
                             "is competing for CPU.", "start_here": "Check Task Manager / Resource Monitor on the host."})
        tables.append({"title": "CPU, last 30 minutes (one sample a minute)", "chart": "cpu",
                       "columns": [["sample_utc", "Minute (UTC)"], ["sql_cpu", "SQL Server %"], ["other_cpu", "Other %"]],
                       "rows": list(reversed(hist))})
    if sch:
        run = sch.get("runnable") or 0
        per = run / max(sch.get("schedulers") or 1, 1)
        tiles.append(_tile("Runnable tasks", _n(run), f"{per:.1f} per CPU waiting for a turn (healthy: under 1)",
                           "HOT" if per >= 2 else "WATCH" if per >= 1 else "OK"))
        used = (sch.get("workers") or 0) / max(sch.get("max_workers") or 1, 1) * 100
        tiles.append(_tile("Worker threads", f"{_n(sch.get('workers'))} / {_n(sch.get('max_workers'))}",
                           f"{used:.0f}% of the maximum in use", "HOT" if used >= 90 else "WATCH" if used >= 75 else "OK"))
        if sch.get("work_queue"):
            findings.append({"severity": "HIGH", "text": f"{sch['work_queue']} task(s) are queued with no worker thread "
                             "to run them (THREADPOOL starvation). New requests cannot start.",
                             "start_here": "Check Who is blocking first: a large blocking chain holds workers."})
    if cfg:
        mx, ctp = cfg.get("max degree of parallelism"), cfg.get("cost threshold for parallelism")
        tiles.append(_tile("Parallelism settings", f"MAXDOP {mx}", f"cost threshold {ctp} · configuration", "INFO"))
        if ctp == 5:
            findings.append({"severity": "LOW", "text": "Configuration: cost threshold for parallelism is still the default of 5, so "
                             "small queries go parallel. Many shops use 30 to 50.",
                             "start_here": "A configuration change: test, then decide through change control."})
    top = _q("top_cpu", TOP_CPU_SQL, inst, errors)
    if db:
        top = [r for r in top if (r.get("database_name") or "").lower() == db.lower()]
    top = top[:10]
    if top or db:
        tables.append({"title": "Top CPU statements run in the last hour (plan cache)" + (f" in {db}" if db else ""),
                       "empty": f"No statement from {db} is among the top CPU users of the last hour." if db else "Nothing to show.",
                       "columns": [["object_name", "Object"], ["database_name", "Database"], ["execution_count", "Runs"],
                                   ["total_cpu_ms", "Total CPU ms"], ["avg_cpu_ms", "Avg CPU ms"],
                                   ["avg_reads", "Avg reads"], ["statement", "Statement"]], "rows": top})
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors,
            "next": ["High CPU with high reads usually means scans: open the top statement's plan in "
                     "Query Store & sniffing.", "Runnable tasks above 1 per CPU for minutes = real CPU pressure.",
                     "CXPACKET alone is not a problem; skewed parallel plans are."]}


# ================================================================== I/O / Storage
FILE_SQL = """
SELECT DB_NAME(vfs.database_id) AS database_name, mf.name AS file_name, mf.type_desc AS file_type,
       LEFT(mf.physical_name, 3) AS drive, vfs.num_of_reads, vfs.num_of_bytes_read, vfs.io_stall_read_ms,
       vfs.num_of_writes, vfs.num_of_bytes_written, vfs.io_stall_write_ms, vfs.size_on_disk_bytes
FROM sys.dm_io_virtual_file_stats(NULL, NULL) AS vfs
JOIN sys.master_files AS mf ON mf.database_id = vfs.database_id AND mf.file_id = vfs.file_id;"""

PENDING_SQL = "SELECT COUNT(*) AS pending, MAX(io_pending_ms_ticks) AS max_pending_ms FROM sys.dm_io_pending_io_requests;"


def _lat(stall, n):
    return round(stall / n, 1) if n else None


def io(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    files = _q("files", FILE_SQL, inst, errors)
    if db:
        files = [f for f in files if (f["database_name"] or "").lower() == db.lower()]
    cur = {(f["database_name"], f["file_name"]): f for f in files}
    secs, prev = _delta("files:" + (db or "").lower(), inst, cur)
    if live_health.live_source() == "demo":
        secs, prev = 60, {(f["database_name"], f["file_name"]): f for f in DEMO["files_prev"]}
    rows = []
    for k, f in cur.items():
        p = prev.get(k) if prev else None
        base = p or {"num_of_reads": 0, "num_of_bytes_read": 0, "io_stall_read_ms": 0, "num_of_writes": 0,
                     "num_of_bytes_written": 0, "io_stall_write_ms": 0}
        r = {x: f[x] - base[x] for x in ("num_of_reads", "num_of_bytes_read", "io_stall_read_ms", "num_of_writes",
                                         "num_of_bytes_written", "io_stall_write_ms")}
        is_log = f["file_type"] == "LOG"
        rl, wl = _lat(r["io_stall_read_ms"], r["num_of_reads"]), _lat(r["io_stall_write_ms"], r["num_of_writes"])
        watch, hot = (5, 20) if is_log else (20, 50)
        key_lat, key_n = (wl, r["num_of_writes"]) if is_log else (rl, r["num_of_reads"])
        lvl = "OK"
        if key_lat is not None and key_n >= (20 if prev else 100):
            lvl = "HOT" if key_lat >= hot else "WATCH" if key_lat >= watch else "OK"
        rows.append({"database": f["database_name"], "file": f["file_name"], "type": f["file_type"], "drive": f["drive"],
                     "reads": r["num_of_reads"], "read_ms": rl, "writes": r["num_of_writes"], "write_ms": wl,
                     "mb": round((r["num_of_bytes_read"] + r["num_of_bytes_written"]) / 1048576, 1),
                     "size_gb": round(f["size_on_disk_bytes"] / 1073741824, 2), "level": lvl,
                     "_io": r["num_of_reads"] + r["num_of_writes"]})
    rows.sort(key=lambda r: -r["_io"])
    span = f"in the last {secs:.0f} s" if prev else "since SQL Server started (reload for live numbers)"
    data = [r for r in rows if r["type"] != "LOG" and r["reads"]]
    logs = [r for r in rows if r["type"] == "LOG" and r["writes"]]
    if rows:
        rd = sum(r["reads"] for r in data)
        avg_r = round(sum((r["read_ms"] or 0) * r["reads"] for r in data) / rd, 1) if rd else None
        wr = sum(r["writes"] for r in logs)
        avg_w = round(sum((r["write_ms"] or 0) * r["writes"] for r in logs) / wr, 1) if wr else None
        tiles.append(_tile("Data file read latency", f"{avg_r} ms" if avg_r is not None else "no reads",
                           f"{_n(rd)} reads {span} · healthy under 20 ms",
                           "INFO" if avg_r is None or rd < 20 else "HOT" if avg_r >= 50 else "WATCH" if avg_r >= 20 else "OK"))
        tiles.append(_tile("Log write latency", f"{avg_w} ms" if avg_w is not None else "no writes",
                           f"{_n(wr)} log writes {span} · healthy under 5 ms",
                           "INFO" if avg_w is None or wr < 20 else "HOT" if avg_w >= 20 else "WATCH" if avg_w >= 5 else "OK"))
        mb = sum(r["mb"] for r in rows)
        tiles.append(_tile("Throughput", f"{mb / secs:,.1f} MB/s" if prev else f"{mb / 1024:,.0f} GB",
                           "read + written " + span, "INFO"))
        for r in rows:
            if r["level"] in ("WATCH", "HOT") and len(findings) < 4:
                what = f"{r['write_ms']} ms per log write" if r["type"] == "LOG" else f"{r['read_ms']} ms per read"
                findings.append({"severity": "HIGH" if r["level"] == "HOT" else "MEDIUM",
                                 "text": f"{r['database']} / {r['file']} on {r['drive']}: {what} {span}.",
                                 "start_here": "If one drive is slow for every file, it is storage; if one database "
                                               "is slow, look for scans in its top queries."})
    pend = (_q("pending", PENDING_SQL, inst, errors) or [{}])[0]
    if pend:
        tiles.append(_tile("I/Os waiting on Windows now", _n(pend.get("pending")),
                           f"oldest {_n(pend.get('max_pending_ms'))} ms" if pend.get("pending") else "none pending",
                           "WATCH" if (pend.get("max_pending_ms") or 0) >= 100 else "OK"))
    for r in rows:
        r.pop("_io", None)
    tables.append({"title": f"Busiest database files ({span})",
                   "columns": [["database", "Database"], ["file", "File"], ["type", "Type"], ["drive", "Drive"],
                               ["reads", "Reads"], ["read_ms", "ms / read"], ["writes", "Writes"],
                               ["write_ms", "ms / write"], ["mb", "MB moved"], ["size_gb", "Size GB"]],
                   "rows": rows[:15], "level_col": "level"})
    too_little = bool(rows) and sum(r["reads"] for r in data) < 20 and sum(r["writes"] for r in logs) < 20
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors, "too_little": too_little,
            "next": ["Slow reads on one database with normal latency elsewhere: a query is scanning. "
                     "Check Long-running & plans.", "Slow on every file of a drive: take it to the storage team "
                     "with these numbers.", "Log writes over 5 ms slow every commit: check the log drive."]}


# ================================================================== Memory
MEM_SQL = """
SELECT (SELECT cntr_value FROM sys.dm_os_performance_counters
        WHERE RTRIM(counter_name) = N'Page life expectancy' AND object_name LIKE N'%Buffer Manager%') AS ple,
       (SELECT cntr_value FROM sys.dm_os_performance_counters
        WHERE RTRIM(counter_name) = N'Memory Grants Pending' AND object_name LIKE N'%Memory Manager%') AS grants_pending,
       (SELECT cntr_value FROM sys.dm_os_performance_counters
        WHERE RTRIM(counter_name) = N'Total Server Memory (KB)' AND object_name LIKE N'%Memory Manager%') AS total_kb,
       (SELECT cntr_value FROM sys.dm_os_performance_counters
        WHERE RTRIM(counter_name) = N'Target Server Memory (KB)' AND object_name LIKE N'%Memory Manager%') AS target_kb,
       m.total_physical_memory_kb, m.available_physical_memory_kb, m.system_memory_state_desc,
       p.physical_memory_in_use_kb, p.process_physical_memory_low, p.process_virtual_memory_low
FROM sys.dm_os_sys_memory AS m CROSS JOIN sys.dm_os_process_memory AS p;"""

GRANTS_SQL = """
SELECT TOP (10) g.session_id, g.dop, g.requested_memory_kb / 1024 AS requested_mb, g.granted_memory_kb / 1024 AS granted_mb,
       g.used_memory_kb / 1024 AS used_mb, g.ideal_memory_kb / 1024 AS ideal_mb, g.wait_time_ms,
       CASE WHEN g.grant_time IS NULL THEN 'WAITING' ELSE 'granted' END AS state, LEFT(t.text, 200) AS statement
FROM sys.dm_exec_query_memory_grants AS g
OUTER APPLY sys.dm_exec_sql_text(g.sql_handle) AS t
ORDER BY g.requested_memory_kb DESC;"""

CLERKS_SQL = """
SELECT TOP (8) type AS clerk, SUM(pages_kb) / 1024 AS mb
FROM sys.dm_os_memory_clerks GROUP BY type ORDER BY SUM(pages_kb) DESC;"""


def memory(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    m = (_q("memory", MEM_SQL, inst, errors) or [{}])[0]
    cfg = _config(inst, errors)
    if m:
        tgt_gb = (m.get("target_kb") or 0) / 1048576
        ple_ok = max(300, int(tgt_gb / 4 * 300))
        ple = m.get("ple") or 0
        tiles.append(_tile("Page life expectancy", f"{_n(ple)} s",
                           f"how long a page stays in memory · for {tgt_gb:.0f} GB aim for over {ple_ok:,} s",
                           "WATCH" if ple < ple_ok else "OK"))
        gp = m.get("grants_pending") or 0
        tiles.append(_tile("Queries waiting for memory", _n(gp), "Memory Grants Pending · should be 0",
                           "HOT" if gp > 0 else "OK"))
        tot, avail = (m.get("total_physical_memory_kb") or 0) / 1048576, (m.get("available_physical_memory_kb") or 0) / 1048576
        low = (m.get("system_memory_state_desc") or "").lower().find("low") >= 0 or m.get("process_physical_memory_low")
        tiles.append(_tile("Windows free memory", f"{avail:,.1f} GB", f"of {tot:,.1f} GB · {m.get('system_memory_state_desc')}",
                           "HOT" if low else "OK"))
        mx = cfg.get("max server memory (MB)")
        tiles.append(_tile("SQL Server memory", f"{(m.get('total_kb') or 0) / 1048576:,.1f} GB",
                           f"target {tgt_gb:,.1f} GB · max server memory "
                           + ("NOT SET (default)" if mx and mx >= 2147483647 else f"{(mx or 0) / 1024:,.1f} GB"),
                           "INFO"))
        if mx and mx >= 2147483647:
            findings.append({"severity": "LOW", "text": "Configuration: max server memory is not set, so SQL Server can take memory "
                             "Windows needs. Leave the OS a few GB.",
                             "start_here": "A configuration change for a senior DBA: sp_configure 'max server memory (MB)'."})
        if gp:
            findings.append({"severity": "HIGH", "text": f"{gp} query(ies) are waiting for a memory grant right now "
                             "(RESOURCE_SEMAPHORE): they cannot even start.",
                             "start_here": "The grants table below shows who holds the memory; large grants usually "
                                           "come from sorts/hashes with bad row estimates."})
        if low:
            findings.append({"severity": "HIGH", "text": "Windows reports low physical memory: SQL Server will be "
                             "trimming its caches.", "start_here": "Check other processes and max server memory."})
    grants = _q("grants", GRANTS_SQL, inst, errors)
    tables.append({"title": "Memory grants now (biggest first)",
                   "columns": [["session_id", "Session"], ["state", "State"], ["requested_mb", "Requested MB"],
                               ["granted_mb", "Granted MB"], ["used_mb", "Used MB"], ["dop", "DOP"],
                               ["wait_time_ms", "Waited ms"], ["statement", "Statement"]],
                   "rows": grants, "empty": "No query holds or waits for a memory grant right now."})
    over = [g for g in grants if g.get("granted_mb") and (g.get("used_mb") or 0) < g["granted_mb"] * 0.2 and g["granted_mb"] >= 100]
    for g in over[:2]:
        findings.append({"severity": "MEDIUM", "text": f"Session {g['session_id']} was granted {g['granted_mb']} MB "
                         f"but uses {g['used_mb']} MB: an over-estimate that keeps memory from other queries.",
                         "start_here": f"Ask 'show me the plan for session {g['session_id']}'."})
    clerks = _q("clerks", CLERKS_SQL, inst, errors)
    if clerks:
        tables.append({"title": "Where SQL Server's memory goes (memory clerks)",
                       "columns": [["clerk", "Clerk"], ["mb", "MB"]], "rows": clerks,
                       "note": "MEMORYCLERK_SQLBUFFERPOOL = cached data pages (good). A large CACHESTORE_SQLCP = "
                               "lots of single-use ad hoc plans."})
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors,
            "next": ["Grants pending > 0 is the clearest memory problem: find the biggest grant.",
                     "Low page life expectancy alone is a symptom: usually a large scan pushed pages out.",
                     "Memory pressure often follows blocking or CPU problems in the certified topology."]}


# ================================================================== TempDB
TEMPDB_SPACE_SQL = """
SELECT SUM(unallocated_extent_page_count) * 8 / 1024 AS free_mb,
       SUM(user_object_reserved_page_count) * 8 / 1024 AS user_mb,
       SUM(internal_object_reserved_page_count) * 8 / 1024 AS internal_mb,
       SUM(version_store_reserved_page_count) * 8 / 1024 AS version_mb,
       SUM(total_page_count) * 8 / 1024 AS total_mb
FROM tempdb.sys.dm_db_file_space_usage;"""

TEMPDB_FILES_SQL = """
SELECT name AS file_name, type_desc AS file_type, size * 8 / 1024 AS size_mb,
       CASE WHEN is_percent_growth = 1 THEN CONVERT(varchar(10), growth) + '%'
            ELSE CONVERT(varchar(20), growth * 8 / 1024) + ' MB' END AS growth, physical_name
FROM tempdb.sys.database_files;"""

TEMPDB_SESS_SQL = """
SELECT TOP (10) x.session_id, s.login_name, s.host_name, s.program_name, x.user_mb, x.internal_mb
FROM (SELECT u.session_id,
             (u.user_objects_alloc_page_count - u.user_objects_dealloc_page_count
              + ISNULL(t.ua, 0) - ISNULL(t.ud, 0)) * 8 / 1024 AS user_mb,
             (u.internal_objects_alloc_page_count - u.internal_objects_dealloc_page_count
              + ISNULL(t.ia, 0) - ISNULL(t.id, 0)) * 8 / 1024 AS internal_mb
      FROM sys.dm_db_session_space_usage AS u
      LEFT JOIN (SELECT session_id, SUM(user_objects_alloc_page_count) AS ua, SUM(user_objects_dealloc_page_count) AS ud,
                        SUM(internal_objects_alloc_page_count) AS ia, SUM(internal_objects_dealloc_page_count) AS id
                 FROM sys.dm_db_task_space_usage GROUP BY session_id) AS t ON t.session_id = u.session_id) AS x
JOIN sys.dm_exec_sessions AS s ON s.session_id = x.session_id
WHERE s.is_user_process = 1 AND (x.user_mb + x.internal_mb) > 0
ORDER BY x.user_mb + x.internal_mb DESC;"""

TEMPDB_LATCH_SQL = """
SELECT COUNT(*) AS waiters, MAX(wait_duration_ms) AS max_wait_ms
FROM sys.dm_os_waiting_tasks
WHERE wait_type LIKE N'PAGELATCH_%' AND resource_description LIKE N'2:%';"""

VERSION_TX_SQL = """
SELECT TOP (5) session_id, transaction_sequence_num, elapsed_time_seconds
FROM sys.dm_tran_active_snapshot_database_transactions ORDER BY elapsed_time_seconds DESC;"""


def tempdb(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    sp = (_q("tempdb_space", TEMPDB_SPACE_SQL, inst, errors) or [{}])[0]
    files = _q("tempdb_files", TEMPDB_FILES_SQL, inst, errors)
    sch = (_q("schedulers", SCHED_SQL, inst, errors) or [{}])[0]
    if sp:
        total = sp.get("total_mb") or 1
        free_pct = (sp.get("free_mb") or 0) / total * 100
        tiles.append(_tile("Free space in tempdb", f"{_n(sp.get('free_mb'))} MB", f"{free_pct:.0f}% of {_n(total)} MB free",
                           "HOT" if free_pct < 10 else "WATCH" if free_pct < 25 else "OK"))
        tiles.append(_tile("Temp tables & variables", f"{_n(sp.get('user_mb'))} MB", "user objects", "INFO"))
        tiles.append(_tile("Sorts, hashes, spools", f"{_n(sp.get('internal_mb'))} MB",
                           "internal objects · spills land here", "WATCH" if (sp.get("internal_mb") or 0) > total * 0.4 else "INFO"))
        tiles.append(_tile("Version store", f"{_n(sp.get('version_mb'))} MB", "row versions for RCSI/snapshot",
                           "WATCH" if (sp.get("version_mb") or 0) > total * 0.3 else "INFO"))
    data = [f for f in files if f["file_type"] == "ROWS"]
    if data:
        cpus = sch.get("cpu_count") or 0
        want = min(8, cpus) if cpus else None
        sizes = {f["size_mb"] for f in data}
        tiles.append(_tile("Data files", f"{len(data)}", f"{'equal' if len(sizes) == 1 else 'UNEQUAL'} sizes"
                           + (f" · {cpus} CPUs: {want} is the usual starting point" if want else ""),
                           "INFO"))
        if len(sizes) > 1:
            findings.append({"severity": "LOW", "text": "Configuration: tempdb data files are different sizes, so SQL Server "
                             "favours the biggest one and allocation contention comes back.",
                             "start_here": "Size all tempdb data files equally, with the same growth (change control)."})
        if any("%" in str(f["growth"]) for f in data):
            findings.append({"severity": "LOW", "text": "Configuration: a tempdb file grows by a percentage; fixed MB growth "
                             "keeps files equal.", "start_here": "Set a fixed growth size."})
    latch = (_q("tempdb_latch", TEMPDB_LATCH_SQL, inst, errors) or [{}])[0]
    if latch:
        tiles.append(_tile("Allocation contention now", _n(latch.get("waiters")),
                           "tasks waiting on tempdb pages (PAGELATCH on 2:x:x)", "WATCH" if latch.get("waiters") else "OK"))
        if latch.get("waiters"):
            findings.append({"severity": "MEDIUM", "text": f"{latch['waiters']} task(s) are waiting on tempdb pages "
                             "in memory right now: allocation contention from heavy temp table use.",
                             "start_here": "Check the file count and sizes above, and which sessions create temp tables."})
    sess = _q("tempdb_sessions", TEMPDB_SESS_SQL, inst, errors)
    tables.append({"title": "Sessions using the most tempdb", "rows": sess, "empty": "No user session is using tempdb now.",
                   "columns": [["session_id", "Session"], ["login_name", "Login"], ["host_name", "Host"],
                               ["program_name", "Program"], ["user_mb", "Temp tables MB"], ["internal_mb", "Sorts/hashes MB"]]})
    vtx = _q("version_tx", VERSION_TX_SQL, inst, errors)
    if vtx and (vtx[0].get("elapsed_time_seconds") or 0) > 600:
        findings.append({"severity": "MEDIUM", "text": f"Session {vtx[0]['session_id']} has had a snapshot transaction "
                         f"open for {vtx[0]['elapsed_time_seconds'] // 60} min: the version store cannot be cleaned "
                         "up behind it.", "start_here": "Find the session in Who is blocking / Long-running."})
    tables.append({"title": "tempdb files", "rows": files,
                   "columns": [["file_name", "File"], ["file_type", "Type"], ["size_mb", "Size MB"], ["growth", "Growth"],
                               ["physical_name", "Path"]]})
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors,
            "next": ["Large 'sorts, hashes, spools' = spills: open the plans of the top sessions.",
                     "A growing version store with a long snapshot transaction: find that session.",
                     "TempDB pressure is a downstream symptom of CPU or blocking in the certified topology."]}


# ================================================================== Transaction log
LOG_BACKUP_SQL = """
SELECT database_name, CONVERT(varchar(19), MAX(backup_finish_date), 120) AS last_log_backup_msdb,
       (SELECT CONVERT(varchar(19), MIN(backup_start_date), 120) FROM msdb.dbo.backupset) AS history_from
FROM msdb.dbo.backupset WHERE type = 'L' GROUP BY database_name;"""

LOG_SQL = """
SELECT d.name AS database_name, d.recovery_model_desc AS recovery, d.log_reuse_wait_desc AS reuse_wait,
       CASE WHEN d.replica_id IS NULL THEN 0 ELSE 1 END AS in_ag,
       CONVERT(decimal(12, 1), ls.total_log_size_mb) AS log_mb, CONVERT(decimal(12, 1), ls.active_log_size_mb) AS used_mb,
       ls.total_vlf_count AS vlfs, CONVERT(varchar(19), ls.log_backup_time, 120) AS last_log_backup,
       CONVERT(decimal(12, 1), ls.log_since_last_log_backup_mb) AS since_backup_mb,
       CASE WHEN drs.last_log_backup_lsn IS NULL THEN 0 ELSE 1 END AS log_chain_started,
       (SELECT CONVERT(varchar(19), MAX(b.backup_finish_date), 120) FROM msdb.dbo.backupset AS b
        WHERE b.database_name = d.name AND b.type = 'D' AND b.is_copy_only = 0) AS last_full_backup
FROM sys.databases AS d
CROSS APPLY sys.dm_db_log_stats(d.database_id) AS ls
LEFT JOIN sys.database_recovery_status AS drs ON drs.database_id = d.database_id
WHERE d.state = 0;"""


def log(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    rows = _q("log", LOG_SQL, inst, errors)
    if db:
        rows = [r for r in rows if (r["database_name"] or "").lower() == db.lower()]
    hist = {h["database_name"]: h for h in _q("log_backups", LOG_BACKUP_SQL, inst, errors)}
    hist_from = next(iter(hist.values()), {}).get("history_from") if hist else None
    for r in rows:
        r["used_pct"] = round(float(r["used_mb"] or 0) / float(r["log_mb"] or 1) * 100, 1)
        lvl = "OK"
        if r["used_pct"] >= 90 and r["reuse_wait"] not in ("NOTHING", "CHECKPOINT"):
            lvl = "HOT"
        elif r["used_pct"] >= 75 or (r["vlfs"] or 0) >= 1000:
            lvl = "WATCH"
        r["fill_level"] = lvl
        if (not r["last_log_backup"] or r["last_log_backup"].startswith("1900")) and hist.get(r["database_name"]):
            r["last_log_backup"] = hist[r["database_name"]]["last_log_backup_msdb"]
        # FULL recovery with no full backup yet = the log chain has not started, so SQL Server still clears
        # the log at each checkpoint (it behaves like SIMPLE) and BACKUP LOG fails with error 4214.
        r["pseudo_simple"] = (r["recovery"] == "FULL" and r.get("log_chain_started") == 0
                              and r["database_name"] not in ("model", "tempdb", "master"))
        r["log_chain"] = ("-" if r["recovery"] != "FULL" else
                          "not started (no full backup)" if r["pseudo_simple"] else "started")
        no_backup = (r["recovery"] == "FULL" and r["database_name"] not in ("model", "tempdb", "master")
                     and not r.get("in_ag") and not r["pseudo_simple"]
                     and (not r["last_log_backup"] or r["last_log_backup"].startswith("1900")))
        if r.get("in_ag") and r["recovery"] == "FULL" and (not r["last_log_backup"] or r["last_log_backup"].startswith("1900")):
            r["last_log_backup"] = "none here (AG: may run on another replica)"
        if no_backup:
            lvl = max(lvl, "WATCH", key=ORDER.get)
            r["last_log_backup"] = "never"
        r["level"] = lvl
        r["_no_backup"] = no_backup
    rows.sort(key=lambda r: (-ORDER[r["level"]], -r["used_pct"]))
    w, _ = _domain_waits("TRANSACTION_LOG_PRESSURE", inst)
    if rows:
        worst = max(rows, key=lambda r: (ORDER[r["fill_level"]], r["used_pct"]))
        tiles.append(_tile("Fullest log", f"{worst['used_pct']}%", f"{worst['database_name']} · {_n(worst['used_mb'], 0)} of "
                           f"{_n(worst['log_mb'], 0)} MB · reuse waits on {worst['reuse_wait']}", worst["fill_level"]))
        nb = [r for r in rows if r["_no_backup"]]
        tiles.append(_tile("FULL recovery, no log backup found", _n(len(nb)), ", ".join(r["database_name"] for r in nb[:3]) or "none",
                           "WATCH" if nb else "OK"))
        mv = max(rows, key=lambda r: r["vlfs"] or 0)
        tiles.append(_tile("Most VLFs", _n(mv["vlfs"]), f"{mv['database_name']} · over 1,000 slows recovery and log backups",
                           "WATCH" if (mv["vlfs"] or 0) >= 1000 else "OK"))
        for r in rows:
            if r["level"] == "HOT":
                findings.append({"severity": "HIGH", "text": f"{r['database_name']}: log is {r['used_pct']}% full and cannot "
                                 f"be reused because of {r['reuse_wait']}.",
                                 "start_here": {"LOG_BACKUP": "Take (or fix) the log backup job.",
                                                "ACTIVE_TRANSACTION": "A long open transaction: check Who is blocking.",
                                                "AVAILABILITY_REPLICA": "An AG secondary is behind: check AG health.",
                                                "REPLICATION": "The log reader is behind: check replication."}.get(
                                     r["reuse_wait"], "Look up this log_reuse_wait_desc before acting.")})
        for r in [r for r in rows if r.get("pseudo_simple")][:3]:
            findings.append({"severity": "LOW", "text": f"{r['database_name']} is set to FULL recovery but has never had a "
                             "full backup, so its log chain has not started: SQL Server still clears the log at each "
                             "checkpoint (it behaves like SIMPLE), and BACKUP LOG fails with error 4214. The log will "
                             "not grow for lack of log backups, but point-in-time restore is not possible yet.",
                             "start_here": "Take a full backup to start the log chain, then schedule log backups "
                                           "(or set SIMPLE recovery if point-in-time restore is not needed)."})
        for r in [r for r in rows if r["_no_backup"]][:3]:
            findings.append({"severity": "MEDIUM", "text": f"{r['database_name']} is in FULL recovery, its log chain has "
                             f"started (last full backup {r.get('last_full_backup') or 'not in msdb history'}), and no log "
                             f"backup is recorded on this instance (sys.dm_db_log_stats and msdb history"
                             f"{' since ' + hist_from[:10] if hist_from else ''}). If none is taken, the log keeps growing.",
                             "start_here": "Confirm with the backup tool or team first (a third-party tool or a purged msdb "
                                           "history can hide backups). Then schedule log backups, or use SIMPLE recovery "
                                           "if point-in-time restore is not needed (a DBA decision)."})
    for r in rows:
        if str(r.get("last_log_backup") or "").startswith("1900") or not r.get("last_log_backup"):
            r["last_log_backup"] = "never" if r["recovery"] != "SIMPLE" else "-"
        r.pop("_no_backup", None)
        r.pop("fill_level", None)
        r.pop("in_ag", None)
        r.pop("pseudo_simple", None)
        r.pop("log_chain_started", None)
    tables.append({"title": "Transaction log per database", "rows": rows, "level_col": "level",
                   "columns": [["database_name", "Database"], ["recovery", "Recovery"], ["log_mb", "Log MB"],
                               ["used_pct", "Used %"], ["reuse_wait", "Why it can't be reused"], ["vlfs", "VLFs"],
                               ["log_chain", "Log chain"], ["last_full_backup", "Last full backup"],
                               ["last_log_backup", "Last log backup"], ["since_backup_mb", "MB since backup"]]})
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors,
            "next": ["WRITELOG over 5 ms per write: the log disk is slow, or commits are row-by-row.",
                     "A log that keeps growing: the 'why it can't be reused' column names the cause.",
                     "HADR_SYNC_COMMIT waits: a synchronous AG secondary is slowing every commit."]}


# ================================================================== Connectivity
CONN_SUM_SQL = """
SELECT COUNT(*) AS sessions,
       SUM(CASE WHEN is_user_process = 1 THEN 1 ELSE 0 END) AS user_sessions,
       SUM(CASE WHEN is_user_process = 1 AND status = N'sleeping' THEN 1 ELSE 0 END) AS sleeping,
       SUM(CASE WHEN is_user_process = 1 AND open_transaction_count > 0 AND status = N'sleeping' THEN 1 ELSE 0 END) AS idle_open_tx,
       (SELECT COUNT(*) FROM sys.dm_os_waiting_tasks WHERE wait_type = N'THREADPOOL') AS threadpool_waiters,
       (SELECT cntr_value FROM sys.dm_os_performance_counters
        WHERE RTRIM(counter_name) = N'Logins/sec' AND object_name LIKE N'%General Statistics%') AS logins_total
FROM sys.dm_exec_sessions;"""

CONN_APPS_SQL = """
SELECT TOP (12) ISNULL(host_name, '') AS host_name, ISNULL(program_name, '') AS program_name, login_name,
       COUNT(*) AS sessions, SUM(CASE WHEN status = N'sleeping' THEN 1 ELSE 0 END) AS sleeping,
       SUM(CASE WHEN open_transaction_count > 0 THEN 1 ELSE 0 END) AS open_tx
FROM sys.dm_exec_sessions WHERE is_user_process = 1
GROUP BY host_name, program_name, login_name ORDER BY COUNT(*) DESC;"""

ASYNC_SQL = """
SELECT r.session_id, s.host_name, s.program_name, s.login_name, r.wait_time AS wait_ms,
       DATEDIFF(SECOND, r.start_time, GETDATE()) AS elapsed_sec, LEFT(t.text, 200) AS statement
FROM sys.dm_exec_requests AS r
JOIN sys.dm_exec_sessions AS s ON s.session_id = r.session_id
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) AS t
WHERE r.wait_type = N'ASYNC_NETWORK_IO';"""


def connectivity(inst, db=None) -> dict:
    errors, tiles, findings, tables = [], [], [], []
    c = (_q("conn_summary", CONN_SUM_SQL, inst, errors) or [{}])[0]
    sch = (_q("schedulers", SCHED_SQL, inst, errors) or [{}])[0]
    if c:
        tiles.append(_tile("User connections", _n(c.get("user_sessions")), f"{_n(c.get('sleeping'))} idle", "INFO"))
        secs, prev = _delta("logins", inst, {"v": c.get("logins_total") or 0})
        if live_health.live_source() == "demo":
            secs, prev = 60, {"v": (c.get("logins_total") or 0) - 90}
        if prev:
            rate = ((c.get("logins_total") or 0) - prev["v"]) / secs
            tiles.append(_tile("New logins per second", f"{rate:,.1f}", "over 50/s often means connection pooling is off",
                               "WATCH" if rate >= 50 else "OK"))
        else:
            tiles.append(_tile("New logins per second", "…", "measured from the next reload", "INFO"))
        tp = c.get("threadpool_waiters") or 0
        tiles.append(_tile("Requests that cannot start", _n(tp), "waiting for a worker thread (THREADPOOL)",
                           "HOT" if tp else "OK"))
        if tp:
            findings.append({"severity": "HIGH", "text": f"{tp} request(s) are waiting for a worker thread: new "
                             "connections and queries cannot start. Applications will see timeouts.",
                             "start_here": "Check Who is blocking: big blocking chains hold worker threads."})
        if c.get("idle_open_tx"):
            findings.append({"severity": "MEDIUM", "text": f"{c['idle_open_tx']} idle session(s) have an open transaction: "
                             "they hold locks while doing nothing.", "start_here": "Ask 'who is blocking?'."})
    if sch:
        used = (sch.get("workers") or 0) / max(sch.get("max_workers") or 1, 1) * 100
        tiles.append(_tile("Worker threads", f"{used:.0f}%", f"{_n(sch.get('workers'))} of {_n(sch.get('max_workers'))} in use",
                           "HOT" if used >= 90 else "WATCH" if used >= 75 else "OK"))
    asyn = _q("async", ASYNC_SQL, inst, errors)
    if asyn:
        findings.append({"severity": "MEDIUM", "text": f"{len(asyn)} request(s) are waiting for the application to read "
                         "their results (ASYNC_NETWORK_IO). SQL Server is done; the client is slow to fetch.",
                         "start_here": "Usually the application processes rows one at a time or asks for far too "
                                       "many rows. Rarely the network itself."})
    tables.append({"title": "Waiting for the application to read results (ASYNC_NETWORK_IO)", "rows": asyn,
                   "empty": "No request is waiting on the client right now.",
                   "columns": [["session_id", "Session"], ["host_name", "Host"], ["program_name", "Program"],
                               ["wait_ms", "Waiting ms"], ["elapsed_sec", "Running s"], ["statement", "Statement"]]})
    tables.append({"title": "Who is connected", "rows": _q("conn_apps", CONN_APPS_SQL, inst, errors),
                   "columns": [["host_name", "Host"], ["program_name", "Program"], ["login_name", "Login"],
                               ["sessions", "Sessions"], ["sleeping", "Idle"], ["open_tx", "Open transactions"]]})
    return {"tiles": tiles, "findings": findings, "tables": tables, "errors": errors,
            "next": ["ASYNC_NETWORK_IO is almost always the application, not the network.",
                     "THREADPOOL is an emergency: look for the blocking chain holding the workers.",
                     "Hundreds of idle connections from one host: check the app's connection pool size."]}


# ================================================================== page
BUILDERS = {"cpu": cpu, "io": io, "memory": memory, "tempdb": tempdb, "log": log, "connectivity": connectivity}


PER_DATABASE = {"io": "Files of this database only.", "log": "This database's log only.",
                "cpu": "Top statements filtered to this database; the CPU tiles are instance-wide."}


def page(slug: str, inst=None, database: str | None = None) -> dict:
    if slug not in BUILDERS:
        raise ValueError(f"Unknown domain: {slug}")
    dom = SLUGS[slug]
    body = BUILDERS[slug](inst, database)
    body.setdefault("too_little", False)
    waits, wait_note = _domain_waits(dom, inst)
    sev = {"HIGH": "HOT", "MEDIUM": "WATCH"}
    levels = ([t["level"] for t in body["tiles"]] + [w["level"] for w in waits]
              + [sev[f["severity"]] for f in body["findings"] if f["severity"] in sev])
    status = max(levels or ["INFO"], key=lambda x: ORDER.get(x, 0))
    if status == "INFO":
        status = "OK" if body["tiles"] else "NO DATA"
    if status == "OK" and body.pop("too_little", False):
        status = "LOW ACTIVITY"
    reasons = [f"{t['label']}: {t['value']}" + (f" ({t['sub']})" if t.get("sub") else "")
               for t in body["tiles"] if t["level"] == status and status in ("HOT", "WATCH")]
    reasons += [w["category"] for w in waits if w["level"] == status and status in ("HOT", "WATCH")]
    if not reasons and status in ("HOT", "WATCH"):
        reasons = [f["text"].split(":")[0][:80] for f in body["findings"] if sev.get(f["severity"]) == status][:2]
    body["findings"].sort(key=lambda f: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(f["severity"], 3))
    headline = {"HOT": f"{DOMAIN_LABEL[dom]} needs attention now",
                "WATCH": f"{DOMAIN_LABEL[dom]}: worth a look",
                "OK": f"{DOMAIN_LABEL[dom]} looks healthy",
                "NO DATA": f"{DOMAIN_LABEL[dom]}: could not read the data",
                "LOW ACTIVITY": f"{DOMAIN_LABEL[dom]}: too little activity to judge"}[status]
    if status == "LOW ACTIVITY":
        reasons = ["fewer than 20 reads and 20 log writes in the sample, so latency cannot be judged; "
                   "this is not the same as healthy"]
    return {"slug": slug, "key": dom, "label": DOMAIN_LABEL[dom], "source": live_health.live_source(),
            "status": status, "headline": headline, "reasons": reasons[:4], "meaning": MEANING[slug],
            "waits": waits, "wait_note": wait_note, "database_scope": database,
            "scope_note": (PER_DATABASE.get(slug) if database and slug in PER_DATABASE else
                           (f"Showing the whole instance: {scope_mod.INSTANCE_WIDE_NOTE}" if database else None)),
            **body}


def summary(slug: str, inst=None, database: str | None = None) -> dict:
    """Short version for the Ask box."""
    p = page(slug, inst, database)
    lines = [f"{t['label']}: {t['value']} ({t['sub']})" for t in p["tiles"]]
    lines += [f["text"] for f in p["findings"][:3]]
    lines += [w["text"] for w in p["waits"][:2]]
    if p.get("scope_note"):
        lines.append(p["scope_note"])
    return {"severity": {"HOT": "HIGH", "WATCH": "MEDIUM", "OK": "CLEAR"}.get(p["status"], "INFO"),
            "headline": p["headline"] + (": " + "; ".join(p["reasons"]) if p["reasons"] else "."),
            "lines": lines + [f"Could not read: {e}" for e in p["errors"][:2]]}


# ================================================================== demo data (labelled DEMO in the UI)
DEMO = {
    "cpu_history": [{"sample_utc": f"2026-12-05 19:{50 - i:02d}:00", "sql_cpu": v, "other_cpu": 4}
                    for i, v in enumerate([62, 71, 78, 74, 66, 58, 41, 33, 28, 22, 18, 15, 14, 12, 12,
                                           11, 10, 10, 9, 9, 9, 8, 8, 8, 7, 7, 7, 6, 6, 6])],
    "schedulers": [{"schedulers": 8, "runnable": 5, "tasks": 64, "workers": 118, "active_workers": 40,
                    "work_queue": 0, "max_workers": 576, "cpu_count": 8, "ht_ratio": 2}],
    "config": [{"name": "max degree of parallelism", "value": 0}, {"name": "cost threshold for parallelism", "value": 5},
               {"name": "max server memory (MB)", "value": 2147483647}, {"name": "min server memory (MB)", "value": 0},
               {"name": "max worker threads", "value": 0}],
    "top_cpu": [{"database_name": "BlockingLab", "object_name": "usp_CustomerOrderHistory", "execution_count": 240,
                 "total_cpu_ms": 1684800, "avg_cpu_ms": 7020, "avg_reads": 1840220, "last_run": "2026-12-05 14:38:00",
                 "statement": "SELECT o.OrderID, o.Amount, o.Status, c.CustomerName FROM dbo.Orders AS o JOIN dbo.Customers AS c ..."},
                {"database_name": "DemoDB", "object_name": None, "execution_count": 9120, "total_cpu_ms": 22800,
                 "avg_cpu_ms": 2, "avg_reads": 41, "last_run": "2026-12-05 14:49:10",
                 "statement": "SELECT TOP (50) * FROM dbo.Orders WHERE Status = @p0"}],
    "files": [{"database_name": "BlockingLab", "file_name": "BlockingLab", "file_type": "ROWS", "drive": "D:\\",
               "num_of_reads": 98000, "num_of_bytes_read": 9_800_000_000, "io_stall_read_ms": 1_250_000,
               "num_of_writes": 5000, "num_of_bytes_written": 300_000_000, "io_stall_write_ms": 40_000,
               "size_on_disk_bytes": 4_000_000_000},
              {"database_name": "BlockingLab", "file_name": "BlockingLab_log", "file_type": "LOG", "drive": "L:\\",
               "num_of_reads": 100, "num_of_bytes_read": 9_000_000, "io_stall_read_ms": 300,
               "num_of_writes": 61000, "num_of_bytes_written": 900_000_000, "io_stall_write_ms": 92_000,
               "size_on_disk_bytes": 1_000_000_000},
              {"database_name": "tempdb", "file_name": "tempdev", "file_type": "ROWS", "drive": "T:\\",
               "num_of_reads": 20000, "num_of_bytes_read": 1_600_000_000, "io_stall_read_ms": 60_000,
               "num_of_writes": 30000, "num_of_bytes_written": 2_400_000_000, "io_stall_write_ms": 150_000,
               "size_on_disk_bytes": 8_000_000_000}],
    "files_prev": [{"database_name": "BlockingLab", "file_name": "BlockingLab", "file_type": "ROWS", "drive": "D:\\",
                    "num_of_reads": 96000, "num_of_bytes_read": 9_600_000_000, "io_stall_read_ms": 1_160_000,
                    "num_of_writes": 4950, "num_of_bytes_written": 296_000_000, "io_stall_write_ms": 39_500,
                    "size_on_disk_bytes": 4_000_000_000},
                   {"database_name": "BlockingLab", "file_name": "BlockingLab_log", "file_type": "LOG", "drive": "L:\\",
                    "num_of_reads": 100, "num_of_bytes_read": 9_000_000, "io_stall_read_ms": 300,
                    "num_of_writes": 59500, "num_of_bytes_written": 880_000_000, "io_stall_write_ms": 90_000,
                    "size_on_disk_bytes": 1_000_000_000},
                   {"database_name": "tempdb", "file_name": "tempdev", "file_type": "ROWS", "drive": "T:\\",
                    "num_of_reads": 19800, "num_of_bytes_read": 1_580_000_000, "io_stall_read_ms": 59_000,
                    "num_of_writes": 29400, "num_of_bytes_written": 2_350_000_000, "io_stall_write_ms": 147_000,
                    "size_on_disk_bytes": 8_000_000_000}],
    "pending": [{"pending": 2, "max_pending_ms": 41}],
    "memory": [{"ple": 412, "grants_pending": 1, "total_kb": 14_680_064, "target_kb": 15_728_640,
                "total_physical_memory_kb": 33_554_432, "available_physical_memory_kb": 1_887_436,
                "system_memory_state_desc": "Available physical memory is high", "physical_memory_in_use_kb": 14_800_000,
                "process_physical_memory_low": 0, "process_virtual_memory_low": 0}],
    "grants": [{"session_id": 88, "dop": 1, "requested_mb": 1024, "granted_mb": 1024, "used_mb": 96, "ideal_mb": 2048,
                "wait_time_ms": 0, "state": "granted",
                "statement": "SELECT o.OrderID, o.Amount ... ORDER BY o.CreatedAt DESC"},
               {"session_id": 91, "dop": 1, "requested_mb": 512, "granted_mb": None, "used_mb": None, "ideal_mb": 512,
                "wait_time_ms": 4000, "state": "WAITING", "statement": "SELECT ... GROUP BY CustomerRef"}],
    "clerks": [{"clerk": "MEMORYCLERK_SQLBUFFERPOOL", "mb": 11800}, {"clerk": "CACHESTORE_SQLCP", "mb": 1350},
               {"clerk": "MEMORYCLERK_SQLQERESERVATIONS", "mb": 1024}, {"clerk": "CACHESTORE_OBJCP", "mb": 210}],
    "tempdb_space": [{"free_mb": 5900, "user_mb": 420, "internal_mb": 1450, "version_mb": 230, "total_mb": 8192}],
    "tempdb_files": [{"file_name": "tempdev", "file_type": "ROWS", "size_mb": 4096, "growth": "512 MB", "physical_name": "T:\\tempdb.mdf"},
                     {"file_name": "temp2", "file_type": "ROWS", "size_mb": 2048, "growth": "10%", "physical_name": "T:\\tempdb_mssql_2.ndf"},
                     {"file_name": "templog", "file_type": "LOG", "size_mb": 2048, "growth": "512 MB", "physical_name": "L:\\templog.ldf"}],
    "tempdb_latch": [{"waiters": 0, "max_wait_ms": None}],
    "tempdb_sessions": [{"session_id": 88, "login_name": "DEMO\\svc_reports", "host_name": "DEMO-APP03",
                         "program_name": "ReportService", "user_mb": 0, "internal_mb": 1408}],
    "version_tx": [],
    "log": [{"database_name": "BlockingLab", "recovery": "FULL", "reuse_wait": "LOG_BACKUP", "log_mb": 1024.0,
             "used_mb": 812.0, "vlfs": 64, "last_log_backup": None, "since_backup_mb": 812.0,
             "log_chain_started": 1, "last_full_backup": "2026-12-05 01:00:12"},
            {"database_name": "dbamaint", "recovery": "FULL", "reuse_wait": "NOTHING", "log_mb": 264.0, "used_mb": 2.0,
             "vlfs": 8, "last_log_backup": None, "since_backup_mb": 0.0, "log_chain_started": 0, "last_full_backup": None},
            {"database_name": "DemoDB", "recovery": "SIMPLE", "reuse_wait": "NOTHING", "log_mb": 256.0, "used_mb": 12.0,
             "vlfs": 16, "last_log_backup": None, "since_backup_mb": 0.0}],
    "conn_summary": [{"sessions": 71, "user_sessions": 38, "sleeping": 30, "idle_open_tx": 1, "threadpool_waiters": 0,
                      "logins_total": 52_000}],
    "conn_apps": [{"host_name": "DEMO-APP03", "program_name": "ReportService", "login_name": "DEMO\\svc_reports",
                   "sessions": 14, "sleeping": 11, "open_tx": 1},
                  {"host_name": "DEMO-APP01", "program_name": "OrderService", "login_name": "DEMO\\svc_orders",
                   "sessions": 12, "sleeping": 10, "open_tx": 0},
                  {"host_name": "DEMO-WS17", "program_name": "Microsoft SQL Server Management Studio - Query",
                   "login_name": "DEMO\\analyst", "sessions": 3, "sleeping": 3, "open_tx": 1}],
    "async": [{"session_id": 77, "host_name": "DEMO-APP03", "program_name": "ReportService", "login_name": "DEMO\\svc_reports",
               "wait_ms": 1200, "elapsed_sec": 14, "statement": "SELECT * FROM dbo.Orders WHERE CreatedAt >= @Since"}],
}
