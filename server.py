"""
SQL-IT-Tech RCA Command Center - MCP server (v0.8)

One root-cause toolset for SQL Server, exposed to AI agents:
  live    : blocking chains, long-running queries + plan interpretation,
            wait statistics, deadlocks, Query Store (parameter sniffing)
  incident: correlation engine over the RCACommandCenter repository
  legacy  : RCA Toolkit v1 flight-recorder captures (dbamaint), read-only

Everything is read-only: no KILL, no plan forcing, no index creation, no
configuration change. Transport: stdio. Never print() here: stdout is MCP.
"""
import json
import logging
import sys

try:  # MCP Python SDK v2
    from mcp.server import MCPServer as _Server
except ImportError:  # MCP Python SDK v1 fallback
    from mcp.server.fastmcp import FastMCP as _Server

import ask
import blockwatch
import instances
import scope
import sessions
import live_health
import rca
import repository

logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                    format="%(asctime)s %(levelname)s rcacc: %(message)s")
log = logging.getLogger("rcacc")

mcp = _Server("rca-command-center")


def _run(fn) -> str:
    try:
        return json.dumps(fn(), indent=2, default=str)
    except Exception as exc:  # report the error to the model instead of crashing
        log.exception("tool failed")
        return json.dumps({"error": type(exc).__name__, "message": str(exc)})


def _i(instance: str):
    """Resolve an instance by name, server or id; empty = default instance."""
    return instances.resolve(instance or None)


def _strip_xml(d: dict) -> dict:
    d = dict(d)
    d.pop("plan_xml", None)
    return d


# =====================================================================
# PLAIN ENGLISH
# =====================================================================
@mcp.tool()
def ask_console(question: str, instance: str = "", database: str = "") -> str:
    """Ask the console a question in plain English, e.g. "why was the app slow yesterday at 3pm?",
    "who is blocking?", "any deadlocks in the last 6 hours?", "show me the plan for session 88".
    Built-in deterministic rules pick the read-only checks and answer in plain English; the
    result says how the question was read, which checks ran, and the time window used (times
    are the server's local time unless the question says UTC). Name a database in the question, or pass
    database, to scope the checks to it: its sessions, blocking, long-running queries, file I/O and log;
    waits, CPU and memory are instance-wide and reported as such. Never changes anything."""
    return _run(lambda: ask.ask(question, instance or None, database or None))


@mcp.tool()
def resolve_time_window(text: str) -> str:
    """Turn a plain-English time ("yesterday 3pm to 3:30", "last 45 minutes", "this morning")
    into begin_utc / end_utc for analyze_incident_window. Server local time unless 'UTC' is said."""
    return _run(lambda: ask.when(text))


# =====================================================================
# LIVE
# =====================================================================
@mcp.tool()
def get_blocking_chains(instance: str = "", database: str = "") -> str:
    """LIVE: every current blocking chain as a tree (head blocker -> blocked sessions), with
    wait types, wait times, the table/index waited on, transaction age, idle time, statements
    and a diagnosis with suggested actions. Read-only."""
    return _run(lambda: scope.filter_snapshot(blockwatch.get_snapshot(_i(instance)), database or None))


@mcp.tool()
def get_head_blockers(instance: str = "") -> str:
    """LIVE: only the root-cause sessions (head blockers) right now: login, host, program,
    last statement, transaction age, sessions blocked, severity and pattern. Read-only."""
    def heads():
        s = blockwatch.get_snapshot(_i(instance))
        out = []
        for c in s["chains"]:
            h = {k: v for k, v in c["head_blocker"].items() if k != "blocking"}
            out.append({**h, "severity": c["severity"], "sessions_blocked_total": c["sessions_blocked_total"],
                        "max_wait_sec": c["max_wait_sec"], "objects_involved": c["objects_involved"],
                        "pattern": c["diagnosis"]["pattern"]})
        return {"server_name": s["server_name"], "blocking_detected": s["blocking_detected"], "head_blockers": out}
    return _run(heads)


@mcp.tool()
def explain_blocking(instance: str = "") -> str:
    """LIVE: use for 'who is blocking?' or 'why is the app hanging?'. Full evidence plus
    diagnosis and actions to explain in plain English. Never kills anything."""
    def evidence():
        s = blockwatch.get_snapshot(_i(instance))
        s["how_to_answer"] = (
            "Explain for someone who may not be a DBA: name the head blocker (session, login, host, program) and why "
            "it blocks; the impact (sessions waiting, longest wait, tables); the evidence (idle time, transaction age, "
            "last statement); numbered next steps. KILL needs human approval and was not run. If blocking_detected is "
            "false, say there is no blocking right now.")
        return s
    return _run(evidence)


@mcp.tool()
def get_long_running_queries(min_seconds: int = 30, instance: str = "", database: str = "") -> str:
    """LIVE: requests running at least min_seconds, with status, waits, blocker, CPU, reads,
    statement and plain-English hints. Use get_query_plan_analysis for the plan."""
    return _run(lambda: scope.filter_long(live_health.get_long_running(max(1, int(min_seconds)), _i(instance)), database or None))


@mcp.tool()
def get_query_plan_analysis(session_id: int, instance: str = "") -> str:
    """LIVE: fetch the execution plan of a running session (live actual rows when available)
    and interpret it: spills, implicit conversions, key lookups, large scans, estimate vs
    actual errors, memory grants, missing indexes and compiled vs runtime parameters
    (parameter sniffing). Suggested indexes are for review only."""
    return _run(lambda: _strip_xml(live_health.get_live_plan(int(session_id), _i(instance))))


@mcp.tool()
def get_wait_statistics(instance: str = "") -> str:
    """LIVE: wait statistics since the previous call (benign waits removed), each explained
    in plain English, mapped to the seven RCA domains, with where to look next."""
    return _run(lambda: live_health.get_waits(15, _i(instance)))


@mcp.tool()
def get_deadlocks(hours: int = 24, instance: str = "") -> str:
    """LIVE: deadlocks from the system_health session in the last N hours: victim, sessions,
    statements, locked objects, how the cycle formed and how to prevent it."""
    return _run(lambda: live_health.get_deadlocks(int(hours), 20, _i(instance)))


@mcp.tool()
def query_store_top(database: str, hours: int = 24, instance: str = "") -> str:
    """LIVE: Query Store top queries for a database with per-plan statistics and flags for
    parameter sniffing suspects (several plans with very different speed), unstable
    durations and forced plans."""
    return _run(lambda: live_health.qs_top(database, int(hours), 25, _i(instance)))


@mcp.tool()
def query_store_plan_analysis(database: str, plan_id: int, instance: str = "") -> str:
    """LIVE: interpret one Query Store plan (compiled parameter values, warnings, operators,
    missing indexes). Read-only: this tool never forces or unforces plans."""
    return _run(lambda: _strip_xml(live_health.qs_plan(database, int(plan_id), _i(instance))))


@mcp.tool()
def get_session_list(mode: str = "blocking", instance: str = "", database: str = "") -> str:
    """LIVE, sp_WhoIsActive style: one row per session with who blocks whom, how long, application,
    host, IP address, login, database, wait and query text. mode: 'blocking' (only sessions in a
    blocking chain), 'active' (running or holding a transaction) or 'all'. Read-only: this tool never
    kills anything and returns no KILL script; ending a session needs the application owner's approval
    and a DBA in the web console."""
    return _run(lambda: sessions.get_sessions(mode, _i(instance), with_kill=False, database=database or None))


@mcp.tool()
def list_instances() -> str:
    """List the SQL Server instances registered in the console (name, server, environment,
    monitored/collect/alerts flags). Pass a name as `instance` to the other tools; empty =
    the default instance. Instances are added or removed only in the web console."""
    return _run(lambda: {"instances": instances.list_all()})


# =====================================================================
# INCIDENT ENGINE (RCACommandCenter)
# =====================================================================
@mcp.tool()
def detect_incidents(hours: int = 24, instance: str = "") -> str:
    """HISTORY: time windows in the last N hours where the collector saw blocking,
    long-running queries or deadlocks. Feed a window to analyze_incident_window."""
    return _run(lambda: repository.detect_incidents(int(hours), 5, (_i(instance) or {}).get("id")))


@mcp.tool()
def analyze_incident_window(begin_utc: str, end_utc: str, instance: str = "", database: str = "") -> str:
    """HISTORY: root-cause analysis for a UTC window ('2026-12-05 19:30:00'): seven-domain
    scoring into PRIMARY/CONTRIBUTING, certified causal edges, offenders (head blockers,
    long-running queries with plan findings, deadlocks), investigation order, narrative.
    Answer from this data only; never invent a cause or number."""
    return _run(lambda: repository.analyze_window(begin_utc, end_utc, (_i(instance) or {}).get("id"), database or None))


@mcp.tool()
def command_center_overview(instance: str = "") -> str:
    """BOTH: 'is anything wrong right now, and what happened recently?' Live blocking,
    top waits, long-running count, recent deadlocks, the live seven-domain picture and the
    most recent detected incident."""
    def both():
        inst = _i(instance)
        snap = blockwatch.get_snapshot(inst)
        waits = live_health.get_waits(15, inst)
        longq = live_health.get_long_running(30, inst)
        dls = live_health.get_deadlocks(24, 20, inst)
        ov = live_health.overview(snap, waits, longq, dls)
        inc = repository.detect_incidents(24, 5, inst["id"] if inst else None)
        return {"server": snap["server_name"], "blocking": {"chains": snap["chain_count"],
                "sessions_blocked": snap["sessions_blocked_total"]},
                "top_waits": waits["delta"][:5] or waits["cumulative"][:5], "long_running": len(longq["queries"]),
                "deadlocks_24h": len(dls["deadlocks"]), "live_domains": ov,
                "latest_incident": inc["incidents"][0] if inc["incidents"] else None}
    return _run(both)


# =====================================================================
# LEGACY: RCA Toolkit v1 flight recorder (dbamaint), read-only
# =====================================================================
@mcp.tool()
def rca_v1_list_captures(database: str = "", limit: int = 20) -> str:
    """LEGACY: list RCA Toolkit v1 flight-recorder captures (dbamaint) with top cause."""
    return _run(lambda: rca.list_captures(database or None, max(1, min(int(limit), 200))))


@mcp.tool()
def rca_v1_get_incident(capture_id: int = 0, database: str = "") -> str:
    """LEGACY: full model of one RCA Toolkit v1 capture: verdict, causes, ranking, coverage,
    certified edges, correlation findings, winner transaction and evidence."""
    return _run(lambda: rca.get_incident(capture_id or None, database or None))


@mcp.tool()
def rca_v1_get_execution(capture_id: int, execution_id: int) -> str:
    """LEGACY: one execution from an RCA Toolkit v1 capture with its exact plan lineage."""
    return _run(lambda: rca.get_execution(int(capture_id), int(execution_id)))


if __name__ == "__main__":
    log.info("RCA Command Center MCP server starting (stdio)")
    mcp.run(transport="stdio")
