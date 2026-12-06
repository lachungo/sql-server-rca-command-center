"""
RCACommandCenter repository: collector + incident correlation engine (v0.3)
SQL-IT-Tech Solutions | Louis Achungo

Collector (writes to RCACommandCenter every COLLECT_INTERVAL_SEC, default 60):
  wait deltas, blocking chains + diagnosis, long-running requests + plan and
  plan interpretation, new deadlocks from system_health.

Incident engine (reads RCACommandCenter for any time window):
  per-domain evidence across the seven domains, deterministic scoring into
  PRIMARY / CONTRIBUTING, certified causal edges and precedence, offenders
  (head blockers, long-running queries with plan findings, deadlocks), an
  investigation order and a plain-English explanation.

Reads of the monitored instance are read-only. Nothing is killed, forced,
indexed or reconfigured.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import blockwatch
import db
import live_health
import plan_analyzer

DOMAINS = live_health.DOMAIN_LABEL
TOPOLOGY = live_health.CAUSAL_TOPOLOGY
ROLE_ORDER = {"PRIMARY": 1, "CONTRIBUTING": 2, None: 9}
CONF_ORDER = {"HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 9}

# plan finding -> domain it is evidence for
FINDING_DOMAIN = {
    "TEMPDB_SPILL": "TEMPDB_PRESSURE", "MEMORY_GRANT_WARNING": "MEMORY_PRESSURE", "MEMORY_OVERGRANT": "MEMORY_PRESSURE",
    "LARGE_SCAN": "IO_STORAGE_LATENCY", "KEY_LOOKUP": "IO_STORAGE_LATENCY", "CARDINALITY_MISMATCH": "CPU_SCHEDULER",
    "PARAMETER_SNIFFING_SIGNAL": "CPU_SCHEDULER", "IMPLICIT_CONVERSION": "CPU_SCHEDULER",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(v):
    return v.isoformat(sep=" ", timespec="seconds") if isinstance(v, datetime) else v


def demo_mode() -> bool:
    return live_health.live_source() == "demo" or not db.repo_configured()


# =========================================================================
# COLLECTOR
# =========================================================================
class Collector:
    """Collects every enabled instance (cc.Instance.CollectEnabled) into RCACommandCenter."""

    def __init__(self):
        self.prev: dict = {}          # instance id -> {"t":, "rows":}
        self.planned: dict = {}       # instance id -> {(session, start)}
        self.per_instance: dict = {}  # instance id -> {"last_run_utc", "last_error", "runs"}
        self.thread: threading.Thread | None = None
        self.stop_flag = threading.Event()
        self.last_run: str | None = None
        self.last_error: str | None = None
        self.last_purge = 0.0
        self.runs = 0

    def interval(self) -> int:
        return int(os.getenv("COLLECT_INTERVAL_SEC", "60"))

    def collect_instance(self, inst: dict) -> dict:
        iid = inst["id"]
        t = time.time()
        rows = live_health._query(live_health.WAIT_SQL, inst=inst)
        cur = {r["wait_type"]: r for r in rows if r["wait_type"] not in live_health.BENIGN}
        deltas, interval = [], None
        prev = self.prev.get(iid)
        if prev is not None:
            interval = round(t - prev["t"], 1)
            for wt, r in cur.items():
                p = prev["rows"].get(wt)
                d = r["wait_time_ms"] - (p["wait_time_ms"] if p else 0)
                if d > 0:
                    c = live_health.classify_wait(wt)
                    deltas.append((wt, c["domain"], c["category"], d,
                                   max(r["signal_wait_time_ms"] - (p["signal_wait_time_ms"] if p else 0), 0),
                                   max(r["waiting_tasks_count"] - (p["waiting_tasks_count"] if p else 0), 0)))
        self.prev[iid] = {"t": t, "rows": cur}
        sig = sum(x[4] for x in deltas)
        tot = sum(x[3] for x in deltas) or 1

        snap = blockwatch.get_snapshot(inst)
        longq = live_health.get_long_running(int(os.getenv("COLLECT_LONG_SEC", "30")), inst)["queries"]
        dls = live_health.get_deadlocks(2, 50, inst)["deadlocks"]
        planned = self.planned.setdefault(iid, set())

        conn = db.get_connection("repo")
        try:
            cur_ = conn.cursor()
            cur_.execute("""INSERT cc.Snapshot (CapturedUTC, ServerName, InstanceID, IntervalSec, BlockingChains,
                                                SessionsBlocked, LongRunning, SignalWaitPct)
                            OUTPUT inserted.SnapshotID VALUES (SYSUTCDATETIME(), ?, ?, ?, ?, ?, ?, ?);""",
                         snap["server_name"], iid, interval, snap["chain_count"], snap["sessions_blocked_total"],
                         len(longq), round(sig / tot * 100, 1) if deltas else None)
            sid = cur_.fetchone()[0]
            if deltas:
                cur_.fast_executemany = True
                cur_.executemany("""INSERT cc.WaitDelta (SnapshotID, WaitType, Domain, Category, WaitMs, SignalMs, Tasks)
                                    VALUES (?, ?, ?, ?, ?, ?, ?);""", [(sid, *d) for d in deltas])
                cur_.fast_executemany = False
            for ch in snap["chains"]:
                h = ch["head_blocker"]
                cur_.execute("""INSERT cc.BlockingChain (SnapshotID, HeadSessionID, HeadTranStarted, Severity, Pattern,
                                    SessionsBlocked, MaxWaitSec, HeadLogin, HeadHost, HeadProgram, HeadDatabase, TranAgeSec,
                                    IdleSec, LocksHeld, HeadStatement, Objects, ChainJson)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
                             sid, h["session_id"], h.get("transaction_started"), ch["severity"], ch["diagnosis"]["pattern"],
                             ch["sessions_blocked_total"], ch["max_wait_sec"], h["login"], h["host"], h["program"],
                             h["database"], h["transaction_age_sec"], h["idle_sec"], h.get("locks_held"),
                             h.get("current_statement") or h.get("last_batch_text"),
                             "; ".join(ch["objects_involved"]), json.dumps(ch, default=str))
            for q in longq:
                key = (q["session_id"], q["start_time"])
                kind = xml = analysis = None
                if key not in planned:
                    try:
                        p = live_health.get_live_plan(q["session_id"], inst)
                        if p.get("plan_xml"):
                            kind, xml, analysis = p["plan_kind"], p["plan_xml"], json.dumps(p["analysis"], default=str)
                            planned.add(key)
                    except Exception:
                        pass
                cur_.execute("""INSERT cc.LongRunning (SnapshotID, SessionID, StartTime, ElapsedSec, DatabaseName, LoginName,
                                    ProgramName, HostName, WaitType, BlockingSessionID, CpuMs, LogicalReads, ObjectName,
                                    QueryHash, StatementText, PlanKind, PlanXml, AnalysisJson)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
                             sid, q["session_id"], q["start_time"], q["elapsed_sec"], q.get("database_name"),
                             q.get("login_name"), q.get("program_name"), q.get("host_name"), q.get("wait_type"),
                             q.get("blocking_session_id") or None, q.get("cpu_ms"), q.get("logical_reads"),
                             q.get("object_name"), q.get("query_hash"), q.get("statement_text"), kind, xml, analysis)
            for d in dls:
                if not d.get("ok"):
                    continue
                xml = live_health.get_deadlock_xml(d["index"], 2, 50, inst)
                victim = next((p["spid"] for p in d["processes"] if p["victim"]), None)
                cur_.execute("""IF NOT EXISTS (SELECT 1 FROM cc.Deadlock WHERE ServerName = ? AND EventUTC = ?)
                                INSERT cc.Deadlock (EventUTC, ServerName, InstanceID, VictimSpid, Summary, DeadlockXml, AnalysisJson)
                                VALUES (?, ?, ?, ?, ?, ?, ?);""",
                             snap["server_name"], d["timestamp_utc"], d["timestamp_utc"], snap["server_name"], iid,
                             victim, d["summary"], xml, json.dumps(d, default=str))
        finally:
            conn.close()
        if len(planned) > 5000:
            planned.clear()
        return {"instance": inst["name"], "snapshot_id": sid, "waits": len(deltas), "chains": snap["chain_count"],
                "long_running": len(longq), "deadlocks_seen": len(dls)}

    def collect_once(self) -> list[dict]:
        if demo_mode():
            raise RuntimeError("Collector needs REPO_SQL_SERVER and LIVE_SOURCE=sql.")
        import instances
        results = []
        for inst in instances.list_all(with_secret=True):
            if not (inst["enabled"] and inst["collect"]):
                continue
            st = self.per_instance.setdefault(inst["id"], {"runs": 0, "last_run_utc": None, "last_error": None})
            try:
                results.append(self.collect_instance(inst))
                st["runs"] += 1
                st["last_error"] = None
            except Exception as exc:
                st["last_error"] = f"{type(exc).__name__}: {exc}"
                results.append({"instance": inst["name"], "error": st["last_error"]})
            st["last_run_utc"] = _iso(_utc_now())
        if time.time() - self.last_purge > 3600:
            conn = db.get_connection("repo")
            try:
                conn.cursor().execute("EXEC cc.usp_Purge @KeepDays = ?;", int(os.getenv("COLLECT_KEEP_DAYS", "14")))
            finally:
                conn.close()
            self.last_purge = time.time()
        self.runs += 1
        self.last_run = _iso(_utc_now())
        return results

    def _loop(self):
        while not self.stop_flag.is_set():
            try:
                self.collect_once()
                self.last_error = None
            except Exception as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
            self.stop_flag.wait(self.interval())

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self._loop, name="rcacc-collector", daemon=True)
        self.thread.start()

    def status(self) -> dict:
        return {"running": bool(self.thread and self.thread.is_alive()), "runs": self.runs,
                "last_run_utc": self.last_run, "last_error": self.last_error, "interval_sec": self.interval(),
                "demo": demo_mode(), "instances": {str(k): v for k, v in self.per_instance.items()}}


COLLECTOR = Collector()


# =========================================================================
# WINDOW DATA (SQL or demo)
# =========================================================================
def _repo_query(sql, *params):
    conn = db.get_connection("repo")
    try:
        cur = conn.cursor()
        cur.execute(sql, *params)
        cols = [c[0] for c in cur.description]
        return [{k: live_health._clean(v) for k, v in zip(cols, r)} for r in cur.fetchall()]
    finally:
        conn.close()


def _demo_window() -> dict:
    """Synthetic 20-minute incident built from the labelled demo fixtures."""
    fx = live_health._fixture()
    base = datetime(2026, 12, 5, 19, 30, 0)
    first = {w["wait_type"]: w for w in fx["waits"]["snapshots"][0]}
    second = {w["wait_type"]: w for w in fx["waits"]["snapshots"][1]}
    snaps, waits, chains, longs = [], [], [], []
    chain = blockwatch._demo_snapshot()["chains"][0]
    plan_xml = live_health.DEMO_PLAN.read_text(encoding="utf-8")
    analysis = plan_analyzer.analyze(plan_xml, "live")
    lq = fx["long_running"][0]
    for i in range(20):
        t = base + timedelta(minutes=i)
        blocking_now = 5 <= i <= 12
        long_now = i >= 8
        snaps.append({"SnapshotID": i + 1, "CapturedUTC": _iso(t), "SessionsBlocked": 3 if blocking_now else 0,
                      "LongRunning": 1 if long_now else 0, "BlockingChains": 1 if blocking_now else 0})
        for wt, w in second.items():
            if wt in live_health.BENIGN:
                continue
            d = w["wait_time_ms"] - first[wt]["wait_time_ms"]
            if wt.startswith("LCK_M_") and not blocking_now:
                d = d // 40
            if wt.startswith(("PAGEIOLATCH", "SOS_SCHEDULER", "RESOURCE_SEMAPHORE")) and long_now:
                d = d * 4
            if d > 0:
                c = live_health.classify_wait(wt)
                waits.append({"SnapshotID": i + 1, "WaitType": wt, "Domain": c["domain"], "Category": c["category"],
                              "WaitMs": d, "SignalMs": 0, "Tasks": 1})
        if blocking_now:
            h = chain["head_blocker"]
            chains.append({"SnapshotID": i + 1, "CapturedUTC": _iso(t), "HeadSessionID": h["session_id"],
                           "HeadTranStarted": "2026-12-05 19:34:31", "Severity": "HIGH", "Pattern": chain["diagnosis"]["pattern"],
                           "SessionsBlocked": 3, "MaxWaitSec": 30.0 + (i - 5) * 60, "HeadLogin": h["login"],
                           "HeadHost": h["host"], "HeadProgram": h["program"], "HeadDatabase": h["database"],
                           "TranAgeSec": 30 + (i - 5) * 60, "IdleSec": 25 + (i - 5) * 60, "LocksHeld": 103,
                           "HeadStatement": h["last_batch_text"], "Objects": "; ".join(chain["objects_involved"]),
                           "ChainJson": json.dumps(chain, default=str)})
        if long_now:
            longs.append({"SnapshotID": i + 1, "CapturedUTC": _iso(t), "SessionID": lq["session_id"],
                          "StartTime": "2026-12-05 19:37:40", "ElapsedSec": 20 + (i - 8) * 60,
                          "DatabaseName": lq["database_name"], "LoginName": lq["login_name"], "ProgramName": lq["program_name"],
                          "HostName": lq["host_name"], "WaitType": "PAGEIOLATCH_SH", "BlockingSessionID": None,
                          "CpuMs": 15000 * (i - 7), "LogicalReads": 1500000 * (i - 7), "ObjectName": lq["object_name"],
                          "QueryHash": lq["query_hash"], "StatementText": lq["statement_text"],
                          "PlanKind": "live query statistics (demo)" if i == 8 else None,
                          "PlanXml": plan_xml if i == 8 else None,
                          "AnalysisJson": json.dumps(analysis) if i == 8 else None})
    dl = live_health.parse_deadlock(live_health.DEMO_XDL.read_text(encoding="utf-8"))
    deadlocks = [{"DeadlockID": 1, "EventUTC": "2026-12-05 19:36:05.112", "VictimSpid": "71", "Summary": dl["summary"],
                  "AnalysisJson": json.dumps(dl)}]
    return {"snapshots": snaps, "waits": waits, "chains": chains, "longs": longs, "deadlocks": deadlocks,
            "server": "DEMO-SQL01", "window": (_iso(base), _iso(base + timedelta(minutes=19)))}


def detect_incidents(hours: int = 24, gap_min: int = 5, inst_id: int | None = None) -> dict:
    """Group problem snapshots/deadlocks into incident windows (newest first)."""
    if demo_mode():
        d = _demo_window()
        pts = [(s["CapturedUTC"], s["SessionsBlocked"], s["LongRunning"], 0) for s in d["snapshots"]
               if s["SessionsBlocked"] or s["LongRunning"]]
        pts += [(x["EventUTC"][:19], 0, 0, 1) for x in d["deadlocks"]]
        source = "demo"
    else:
        rows = _repo_query("""SELECT CapturedUTC, SessionsBlocked, LongRunning, 0 AS Deadlocks FROM cc.Snapshot
                              WHERE CapturedUTC >= DATEADD(HOUR, -?, SYSUTCDATETIME())
                                AND (SessionsBlocked > 0 OR LongRunning > 0)
                                AND (? IS NULL OR InstanceID = ?)
                              UNION ALL
                              SELECT EventUTC, 0, 0, 1 FROM cc.Deadlock
                              WHERE EventUTC >= DATEADD(HOUR, -?, SYSUTCDATETIME())
                                AND (? IS NULL OR InstanceID = ?);""",
                           int(hours), inst_id, inst_id, int(hours), inst_id, inst_id)
        pts = [(r["CapturedUTC"][:19], r["SessionsBlocked"], r["LongRunning"], r["Deadlocks"]) for r in rows]
        source = "sql"
    pts.sort()
    windows = []
    for ts, blk, lr, dl in pts:
        t = datetime.fromisoformat(ts)
        if windows and t - windows[-1]["_end"] <= timedelta(minutes=gap_min):
            w = windows[-1]
        else:
            w = {"_start": t, "_end": t, "max_blocked": 0, "max_long": 0, "deadlocks": 0, "points": 0}
            windows.append(w)
        w["_end"] = max(w["_end"], t)
        w["max_blocked"] = max(w["max_blocked"], blk)
        w["max_long"] = max(w["max_long"], lr)
        w["deadlocks"] += dl
        w["points"] += 1
    out = []
    for w in reversed(windows):
        s, e = w.pop("_start") - timedelta(minutes=1), w.pop("_end") + timedelta(minutes=1)
        out.append({**w, "start_utc": _iso(s), "end_utc": _iso(e),
                    "label": ", ".join(x for x in (
                        f"{w['max_blocked']} blocked" if w["max_blocked"] else "",
                        f"{w['max_long']} long-running" if w["max_long"] else "",
                        f"{w['deadlocks']} deadlock(s)" if w["deadlocks"] else "") if x)})
    return {"source": source, "hours": hours, "incidents": out}


def _window_rows(begin: str, end: str, inst_id: int | None = None) -> dict:
    if demo_mode():
        d = _demo_window()
        inside = lambda ts: begin <= ts[:19] <= end  # noqa: E731
        ids = {s["SnapshotID"] for s in d["snapshots"] if inside(s["CapturedUTC"])}
        return {"server": d["server"], "snapshots": [s for s in d["snapshots"] if s["SnapshotID"] in ids],
                "waits": [w for w in d["waits"] if w["SnapshotID"] in ids],
                "chains": [c for c in d["chains"] if c["SnapshotID"] in ids],
                "longs": [x for x in d["longs"] if x["SnapshotID"] in ids],
                "deadlocks": [x for x in d["deadlocks"] if inside(x["EventUTC"])], "source": "demo"}
    snaps = _repo_query("""SELECT SnapshotID, CapturedUTC, ServerName, SessionsBlocked, LongRunning, BlockingChains
                           FROM cc.Snapshot WHERE CapturedUTC BETWEEN ? AND ? AND (? IS NULL OR InstanceID = ?)
                           ORDER BY CapturedUTC;""", begin, end, inst_id, inst_id)
    waits = _repo_query("""SELECT w.SnapshotID, w.WaitType, w.Domain, w.Category, w.WaitMs, w.SignalMs, w.Tasks
                           FROM cc.WaitDelta AS w JOIN cc.Snapshot AS s ON s.SnapshotID = w.SnapshotID
                           WHERE s.CapturedUTC BETWEEN ? AND ? AND (? IS NULL OR s.InstanceID = ?);""",
                        begin, end, inst_id, inst_id)
    chains = _repo_query("""SELECT b.*, s.CapturedUTC FROM cc.BlockingChain AS b
                            JOIN cc.Snapshot AS s ON s.SnapshotID = b.SnapshotID
                            WHERE s.CapturedUTC BETWEEN ? AND ? AND (? IS NULL OR s.InstanceID = ?);""",
                         begin, end, inst_id, inst_id)
    longs = _repo_query("""SELECT l.*, s.CapturedUTC FROM cc.LongRunning AS l
                           JOIN cc.Snapshot AS s ON s.SnapshotID = l.SnapshotID
                           WHERE s.CapturedUTC BETWEEN ? AND ? AND (? IS NULL OR s.InstanceID = ?);""",
                        begin, end, inst_id, inst_id)
    dls = _repo_query("""SELECT DeadlockID, EventUTC, VictimSpid, Summary, AnalysisJson FROM cc.Deadlock
                         WHERE EventUTC BETWEEN ? AND ? AND (? IS NULL OR InstanceID = ?)
                         ORDER BY EventUTC;""", begin, end, inst_id, inst_id)
    return {"server": snaps[0]["ServerName"] if snaps else "?", "snapshots": snaps, "waits": waits,
            "chains": chains, "longs": longs, "deadlocks": dls, "source": "sql"}


# =========================================================================
# INCIDENT CORRELATION ENGINE
# =========================================================================
def analyze_window(begin_utc: str, end_utc: str, inst_id: int | None = None, database: str | None = None) -> dict:
    d = _window_rows(begin_utc, end_utc, inst_id)
    snaps = d["snapshots"]
    if not snaps and not d["deadlocks"]:
        return {"source": d["source"], "error": "NO_DATA",
                "message": "No collected data in that window. Is the collector running?"}

    # ---- waits per domain over the whole window -----------------------
    # sys.dm_os_wait_stats adds a wait only when it ENDS. Sessions still blocked when the window closes
    # are invisible there, so the lock time seen in each blocking snapshot (sessions blocked x seconds
    # since the previous snapshot) is used as well. The larger of the two is kept, never the sum, so a
    # wait that ends inside the window is not counted twice.
    def _sec(t):
        return datetime.fromisoformat(str(t)[:19])
    ordered = sorted(snaps, key=lambda x: str(x["CapturedUTC"]))
    inflight_by_snap: dict = {}
    prev_t = None
    for x in ordered:
        gap = (_sec(x["CapturedUTC"]) - prev_t).total_seconds() if prev_t else COLLECTOR.interval()
        prev_t = _sec(x["CapturedUTC"])
        if x.get("SessionsBlocked"):
            inflight_by_snap[x["SnapshotID"]] = int(x["SessionsBlocked"]) * max(1.0, min(gap, 3 * COLLECTOR.interval())) * 1000
    inflight_ms = sum(inflight_by_snap.values())
    completed_lock_ms = sum(w["WaitMs"] for w in d["waits"] if w["Domain"] == "BLOCKING_WAIT_CHAIN")
    extra_lock_ms = max(0.0, inflight_ms - completed_lock_ms)

    total_wait = (sum(w["WaitMs"] for w in d["waits"]) + extra_lock_ms) or 1
    by_type: dict = {}
    for w in d["waits"]:
        x = by_type.setdefault(w["WaitType"], {"wait_type": w["WaitType"], "domain": w["Domain"],
                                               "category": w["Category"], "wait_ms": 0})
        x["wait_ms"] += w["WaitMs"]
    if extra_lock_ms > 0:
        by_type["LCK_M_* (still waiting)"] = {"wait_type": "LCK_M_* (still waiting)", "domain": "BLOCKING_WAIT_CHAIN",
                                              "category": "Locking, in progress", "wait_ms": extra_lock_ms}
    top_waits = sorted(by_type.values(), key=lambda x: -x["wait_ms"])[:12]
    for x in top_waits:
        x["pct"] = round(x["wait_ms"] / total_wait * 100, 1)
        x["meaning"] = ("Lock waits still in progress, seen in the blocking snapshots. SQL Server's wait statistics "
                        "only count a wait once it ends, so these would otherwise be missing."
                        if x["wait_type"] == "LCK_M_* (still waiting)" else live_health.classify_wait(x["wait_type"])["meaning"])
    share = {k: 0.0 for k in DOMAINS}
    for x in by_type.values():
        if x["domain"] in share:
            share[x["domain"]] += x["wait_ms"] / total_wait * 100

    # timeline: per snapshot, wait ms by domain + blocked sessions
    timeline = []
    per_snap: dict = {}
    for w in d["waits"]:
        if w["Domain"]:
            per_snap.setdefault(w["SnapshotID"], {}).setdefault(w["Domain"], 0)
            per_snap[w["SnapshotID"]][w["Domain"]] += w["WaitMs"]
    for sid_, ms in inflight_by_snap.items():
        dd = per_snap.setdefault(sid_, {})
        dd["BLOCKING_WAIT_CHAIN"] = max(dd.get("BLOCKING_WAIT_CHAIN", 0), ms)
    for s in snaps:
        timeline.append({"t": s["CapturedUTC"], "blocked": s["SessionsBlocked"], "long": s["LongRunning"],
                         "domains": per_snap.get(s["SnapshotID"], {})})

    # ---- offenders -----------------------------------------------------
    heads: dict = {}
    for c in d["chains"]:
        k = (c["HeadSessionID"], c.get("HeadTranStarted"))
        h = heads.setdefault(k, {"session_id": c["HeadSessionID"], "login": c["HeadLogin"], "host": c["HeadHost"],
                                 "program": c["HeadProgram"], "database": c["HeadDatabase"], "pattern": c["Pattern"],
                                 "statement": c["HeadStatement"], "objects": c["Objects"], "snapshots": 0,
                                 "max_blocked": 0, "max_wait_sec": 0, "max_tran_age_sec": 0, "severity": c["Severity"],
                                 "first_seen": c.get("CapturedUTC"), "last_seen": c.get("CapturedUTC")})
        h["snapshots"] += 1
        h["max_blocked"] = max(h["max_blocked"], c["SessionsBlocked"] or 0)
        h["max_wait_sec"] = max(h["max_wait_sec"], c["MaxWaitSec"] or 0)
        h["max_tran_age_sec"] = max(h["max_tran_age_sec"], c["TranAgeSec"] or 0)
        h["last_seen"] = c.get("CapturedUTC") or h["last_seen"]
    head_list = sorted(heads.values(), key=lambda h: (-h["max_wait_sec"], -h["max_blocked"]))

    queries: dict = {}
    for q in d["longs"]:
        k = (q["SessionID"], q["StartTime"])
        x = queries.setdefault(k, {"session_id": q["SessionID"], "start_time": q["StartTime"], "database": q["DatabaseName"],
                                   "login": q["LoginName"], "program": q["ProgramName"], "object": q["ObjectName"],
                                   "statement": q["StatementText"], "max_elapsed_sec": 0, "max_cpu_ms": 0,
                                   "max_reads": 0, "waits": set(), "blocked_by": None, "analysis": None,
                                   "has_plan": False, "snapshot_id": None})
        # StartTime comes from sys.dm_exec_requests in the server's LOCAL time. For the timeline, derive the
        # start in UTC from the collection time minus the elapsed seconds (works for already-stored data too).
        if q.get("CapturedUTC") is not None and q.get("ElapsedSec") is not None:
            cap = q["CapturedUTC"] if isinstance(q["CapturedUTC"], datetime) else datetime.fromisoformat(str(q["CapturedUTC"])[:19])
            su = (cap.replace(tzinfo=None) - timedelta(seconds=int(q["ElapsedSec"] or 0))).strftime("%Y-%m-%d %H:%M:%S")
            x["start_utc"] = min(x.get("start_utc") or su, su)
        x["max_elapsed_sec"] = max(x["max_elapsed_sec"], q["ElapsedSec"] or 0)
        x["max_cpu_ms"] = max(x["max_cpu_ms"], q["CpuMs"] or 0)
        x["max_reads"] = max(x["max_reads"], q["LogicalReads"] or 0)
        if q["WaitType"]:
            x["waits"].add(q["WaitType"])
        if q["BlockingSessionID"]:
            x["blocked_by"] = q["BlockingSessionID"]
        if q.get("AnalysisJson") and not x["analysis"]:
            x["analysis"] = json.loads(q["AnalysisJson"])
            x["has_plan"] = True
            x["snapshot_id"] = q["SnapshotID"]
    query_list = []
    for x in sorted(queries.values(), key=lambda x: -x["max_elapsed_sec"]):
        x["waits"] = sorted(x["waits"])
        a = x.pop("analysis")
        x["plan_summary"] = a["plain_english"] if a else None
        x["plan_findings"] = a["findings"][:6] if a else []
        query_list.append(x)

    deadlocks = []
    for r in d["deadlocks"]:
        a = json.loads(r["AnalysisJson"]) if r.get("AnalysisJson") else {}
        deadlocks.append({"deadlock_id": r["DeadlockID"], "event_utc": r["EventUTC"], "victim": r["VictimSpid"],
                          "summary": r["Summary"], "story": a.get("story", []), "advice": a.get("advice", [])})

    # ---- domain scoring -------------------------------------------------
    evidence = {k: [] for k in DOMAINS}
    anchors: dict = {}
    score = {k: round(share[k], 1) for k in DOMAINS}
    kinds = {k: set() for k in DOMAINS}
    for k in DOMAINS:
        if share[k] >= 5:
            evidence[k].append(f"{share[k]:.1f}% of wait time in the window")
            kinds[k].add("waits")
    if head_list:
        worst = head_list[0]
        bonus = 40 if worst["max_wait_sec"] >= 60 else 20
        score["BLOCKING_WAIT_CHAIN"] += bonus
        kinds["BLOCKING_WAIT_CHAIN"].add("blocking")
        evidence["BLOCKING_WAIT_CHAIN"].append(
            f"head blocker session {worst['session_id']} blocked up to {worst['max_blocked']} session(s), "
            f"longest wait {worst['max_wait_sec']:.0f}s ({worst['pattern']})")
    if deadlocks:
        score["BLOCKING_WAIT_CHAIN"] += min(20 * len(deadlocks), 40)
        kinds["BLOCKING_WAIT_CHAIN"].add("deadlocks")
        evidence["BLOCKING_WAIT_CHAIN"].append(f"{len(deadlocks)} deadlock(s)")
    for q in query_list:
        if q["blocked_by"]:
            continue
        doms = {live_health.classify_wait(w)["domain"] for w in q["waits"]} - {None}
        doms |= {FINDING_DOMAIN[f["type"]] for f in q["plan_findings"] if f["type"] in FINDING_DOMAIN}
        if q["max_cpu_ms"] and q["max_elapsed_sec"] and q["max_cpu_ms"] / 1000 >= q["max_elapsed_sec"] * 0.5:
            doms.add("CPU_SCHEDULER")
        for dom in doms:
            anchors.setdefault(dom, []).append(q)
            score[dom] += 15
            kinds[dom].add("queries")
            evidence[dom].append(f"session {q['session_id']} ran {q['max_elapsed_sec']}s"
                                 + (f" ({q['object']})" if q["object"] else ""))
    top = max(score.values()) or 1
    causes = []
    for k in DOMAINS:
        s = score[k]
        if s >= 50 and s >= top * 0.6:
            role = "PRIMARY"
        elif s >= 15:
            role = "CONTRIBUTING"
        else:
            continue
        conf = "HIGH" if len(kinds[k]) >= 2 and s >= 50 else "MEDIUM" if (len(kinds[k]) >= 2 or s >= 50) else "LOW"
        causes.append({"domain": k, "display": DOMAINS[k], "role": role, "confidence": conf,
                       "score": round(s, 1), "evidence_types": sorted(kinds[k]), "evidence": evidence[k]})
    causes.sort(key=lambda c: (ROLE_ORDER[c["role"]], -c["score"]))
    cov = {c["domain"]: c for c in causes}

    # ---- evidence coverage: missing telemetry is never "healthy" -------
    interval = int(os.getenv("COLLECT_INTERVAL_SEC", "60"))
    try:
        span = (datetime.fromisoformat(end_utc[:19]) - datetime.fromisoformat(begin_utc[:19])).total_seconds()
    except ValueError:
        span = 0
    expected = max(1, int(span // interval) + 1)
    # Coverage = collection intervals that hold at least one snapshot. Counting snapshots overstates it
    # when two collectors ran at once (e.g. a console started twice), which gave "125 of 121".
    t_begin = datetime.fromisoformat(begin_utc[:19])

    def _bucket(t):
        return int((datetime.fromisoformat(str(t)[:19]) - t_begin).total_seconds() // interval)
    buckets = {_bucket(x["CapturedUTC"]) for x in snaps}
    snap_bucket = {x["SnapshotID"]: _bucket(x["CapturedUTC"]) for x in snaps}
    wait_buckets = {snap_bucket.get(w["SnapshotID"]) for w in d["waits"]} - {None}
    coverage_pct = round(min(100.0, len(buckets) / expected * 100), 0)
    wait_coverage_pct = round(min(100.0, len(wait_buckets) / expected * 100), 0)
    gaps = []
    times = sorted(datetime.fromisoformat(x["CapturedUTC"][:19]) for x in snaps)
    for t0, t1 in zip(times, times[1:]):
        if (t1 - t0).total_seconds() > interval * 2.5:
            gaps.append(f"{_iso(t0)} → {_iso(t1)}")
    evidence_coverage = {
        "snapshots": min(len(buckets), expected), "raw_snapshots": len(snaps), "expected_snapshots": expected,
        "coverage_pct": coverage_pct,
        "wait_coverage_pct": wait_coverage_pct, "gaps": gaps[:10],
        "status": "FULL" if coverage_pct >= 90 else "PARTIAL" if coverage_pct >= 40 else "INSUFFICIENT",
    }

    # ---- temporal precedence: which domain rose first -----------------
    order_snaps = sorted(snaps, key=lambda x: x["CapturedUTC"])
    first_seen: dict = {}
    for dom in DOMAINS:
        series = [(x["CapturedUTC"], per_snap.get(x["SnapshotID"], {}).get(dom, 0),
                   sum(per_snap.get(x["SnapshotID"], {}).values()) or 1) for x in order_snaps]
        vals = sorted(v for _, v, _ in series if v > 0)
        if len(vals) >= 2:
            base = vals[0]   # quietest collection in the window = local baseline
            hit = next((t for t, v, tot in series if v >= 2 * base and v / tot >= 0.10 and v >= 1000), None)
            if hit:
                first_seen[dom] = hit[:19]
    blk_times = [c.get("CapturedUTC") for c in d["chains"] if c.get("CapturedUTC")] + \
                [str(x["event_utc"])[:19] for x in deadlocks if x.get("event_utc")]
    if blk_times:
        t = min(x[:19] for x in blk_times)
        first_seen["BLOCKING_WAIT_CHAIN"] = min(first_seen.get("BLOCKING_WAIT_CHAIN", t), t)
    for dom, qs in anchors.items():
        starts = [q["start_utc"] for q in qs if q.get("start_utc")]
        if starts:
            first_seen[dom] = min(first_seen.get(dom, min(starts)), min(starts))
    sequence = sorted(((first_seen[k], k) for k in cov if k in first_seen))
    # Two domains first seen within one collection interval cannot be put in order: mark them as together.
    seq_groups, grp = [], 0
    for i, (t, k) in enumerate(sequence):
        if i and (datetime.fromisoformat(t[:19]) - datetime.fromisoformat(sequence[i - 1][0][:19])).total_seconds() > interval:
            grp += 1
        seq_groups.append(grp)

    def _ts(x):
        return datetime.fromisoformat(x[:19])

    # ---- correlation (certified topology, upstream must be as strong) ---
    edges, findings, upstream = [], [], []
    for a, b, cls in TOPOLOGY:
        ua, ub = cov.get(a), cov.get(b)
        active = bool(ua and ub)
        ka = (ROLE_ORDER[ua["role"]], CONF_ORDER[ua["confidence"]]) if ua else None
        kb = (ROLE_ORDER[ub["role"]], CONF_ORDER[ub["confidence"]]) if ub else None
        leads = bool(active and cls == "CERTIFIED_CAUSAL" and (ka < kb or (ka == kb and ua["score"] > ub["score"])))
        # Same query behind both ends: one query, not one domain causing another.
        sa = {q["session_id"] for q in anchors.get(a, [])}
        sb = {q["session_id"] for q in anchors.get(b, [])}
        same_query = bool(active and sa and sa <= sb and not (kinds[a] & {"blocking", "deadlocks"}))
        if same_query:
            leads = False
        contradicted = False
        if leads and a in first_seen and b in first_seen and \
                (_ts(first_seen[a]) - _ts(first_seen[b])).total_seconds() > interval:
            leads, contradicted = False, True
        edges.append({"from": a, "to": b, "classification": cls, "active": active, "leads": leads,
                      "contradicted": contradicted})
        if contradicted:
            findings.append({"kind": "CONTRADICTION", "severity": "MEDIUM",
                             "text": f"Timing contradicts the certified edge {DOMAINS[a]} → {DOMAINS[b]}: "
                                     f"{DOMAINS[b]} rose at {first_seen[b][11:16]}, before {DOMAINS[a]} at "
                                     f"{first_seen[a][11:16]}. {DOMAINS[b]} is not treated as a symptom of "
                                     f"{DOMAINS[a]} in this window."})
        if leads:
            upstream.append(a)
            own = [q for q in anchors.get(b, [])]
            txt = (f"{DOMAINS[a]} ({ua['role']}/{ua['confidence']}) → {DOMAINS[b]} ({ub['role']}/{ub['confidence']}): "
                   f"certified causal edge, so part of the {DOMAINS[b].lower()} signal is likely a symptom of "
                   f"{DOMAINS[a].lower()}.")
            if own:
                q = own[0]
                kinds_ = ", ".join(sorted({f["type"].replace("_", " ").lower() for f in q["plan_findings"]
                                           if FINDING_DOMAIN.get(f["type"]) == b})) or "its own waits"
                txt += (f" But {DOMAINS[b].lower()} also has its own anchor: session {q['session_id']}"
                        f"{' (' + q['object'] + ')' if q['object'] else ''} was not blocked and shows {kinds_}. "
                        f"Fix {DOMAINS[a].lower()} first, and investigate that query separately.")
            else:
                txt += f" Fix {DOMAINS[a].lower()} first, then re-check {DOMAINS[b].lower()}."
            findings.append({"kind": "CAUSAL_EDGE", "severity": "HIGH", "text": txt})
        elif active and cls == "REFERENCE_ONLY":
            findings.append({"kind": "REFERENCE_ONLY", "severity": "MEDIUM",
                             "text": f"{DOMAINS[a]} and {DOMAINS[b]} are both elevated, but that link is reference-only: "
                                     f"do not assume one caused the other."})
        elif same_query:
            findings.append({"kind": "CAUSAL_EDGE_CONTEXT", "severity": "INFO",
                             "text": f"Certified edge {DOMAINS[a]} → {DOMAINS[b]} is present, but the same query "
                                     f"(session {', '.join(map(str, sorted(sa)))}) is behind both: that is one query "
                                     f"causing several symptoms, not one domain causing another."})
        elif active:
            findings.append({"kind": "CAUSAL_EDGE_CONTEXT", "severity": "INFO",
                             "text": f"Certified edge {DOMAINS[a]} → {DOMAINS[b]} present, but the upstream evidence is "
                                     f"weaker; treated as context."})
    multi = {}
    for dom, qs in anchors.items():
        for q in qs:
            multi.setdefault(q["session_id"], (q, set()))[1].add(dom)
    for sid_, (q, doms_) in multi.items():
        if len(doms_) >= 2:
            findings.append({"kind": "SHARED_EXECUTION", "severity": "HIGH",
                             "text": f"One query explains {len(doms_)} domains: session {sid_}"
                                     f"{' (' + q['object'] + ')' if q['object'] else ''} drives "
                                     f"{', '.join(DOMAINS[d] for d in sorted(doms_))}. Tune that query once instead "
                                     f"of chasing each symptom."})
    blocked_victims = [q for q in query_list if q["blocked_by"]]
    if blocked_victims:
        findings.append({"kind": "VICTIMS_NOT_CULPRITS", "severity": "HIGH",
                         "text": f"{len(blocked_victims)} long-running request(s) were only waiting on a blocker "
                                 f"(sessions {', '.join(str(q['session_id']) for q in blocked_victims[:5])}). "
                                 f"Their duration is lock waiting: do not tune those queries."})
    for q in query_list:
        if any(f["type"] == "PARAMETER_SNIFFING_SIGNAL" for f in q["plan_findings"]):
            findings.append({"kind": "PARAMETER_SNIFFING", "severity": "HIGH",
                             "text": f"Session {q['session_id']} ({q['object'] or 'ad hoc'}) ran a plan compiled for "
                                     f"different parameter values: parameter sniffing is a likely factor."})
        if any(f["type"] == "TEMPDB_SPILL" for f in q["plan_findings"]):
            findings.append({"kind": "SPILL", "severity": "MEDIUM",
                             "text": f"Session {q['session_id']} spilled to tempdb: its memory grant was sized for far "
                                     f"fewer rows than it processed."})
    if head_list and head_list[0]["pattern"] == "IDLE_SESSION_WITH_OPEN_TRANSACTION":
        h = head_list[0]
        findings.append({"kind": "OPEN_TRANSACTION", "severity": "HIGH",
                         "text": f"The head blocker (session {h['session_id']}, {h['program']}) sat idle with an open "
                                 f"transaction for up to {h['max_tran_age_sec']//60} min: a COMMIT/ROLLBACK never ran."})

    order = []
    for k in sorted(set(upstream), key=lambda k: (ROLE_ORDER[cov[k]["role"]], -cov[k]["score"])):
        order.append(f"{DOMAINS[k]}: upstream of other elevated domains")
    shared = [(sid_, q, doms_) for sid_, (q, doms_) in multi.items() if len(doms_) >= 2]
    for sid_, q, doms_ in shared:
        order.append(f"Session {sid_} query{' (' + q['object'] + ')' if q['object'] else ''}: one query behind "
                     f"{len(doms_)} domains; interpret its plan")
    covered = set().union(*[d_ for _, _, d_ in shared]) if shared else set()
    for c in causes:
        if c["domain"] not in upstream and c["domain"] not in covered:
            order.append(f"{c['display']} ({c['role']}/{c['confidence']})")
    # ---- sequence finding ------------------------------------------------
    if len(sequence) >= 2:
        t0 = _ts(sequence[0][0])
        steps = []
        for g in sorted(set(seq_groups)):
            members = [(t, k) for (t, k), gg in zip(sequence, seq_groups) if gg == g]
            t = members[0][0]
            names = " + ".join(DOMAINS[k] for _, k in members)
            steps.append(f"{names} at {t[11:16]}" + (f" (+{int((_ts(t) - t0).total_seconds() // 60)} min)" if _ts(t) > t0 else ""))
        first_group = [k for (t, k), gg in zip(sequence, seq_groups) if gg == 0]
        if len(set(seq_groups)) == 1:
            tail = (f" They appeared within one {interval} s collection of each other, so the order between them "
                    "cannot be told apart from this data.")
        elif len(first_group) > 1:
            tail = (f" {' and '.join(DOMAINS[k] for k in first_group)} appeared in the same {interval} s collection, "
                    "so which of those came first cannot be told apart.")
        else:
            tail = f" {DOMAINS[first_group[0]]} was first."
        findings.insert(0, {"kind": "TEMPORAL_PRECEDENCE", "severity": "HIGH" if len(set(seq_groups)) > 1 else "INFO",
                            "text": "Order in which domains became abnormal: " + " → ".join(steps) + "." + tail})

    # ---- why the other domains were ruled out ------------------------------
    ruled_out = []
    for k in DOMAINS:
        c = cov.get(k)
        if c and c["role"] == "PRIMARY":
            continue
        if c:
            why = (f"score {c['score']} is below the PRIMARY threshold (50)" if c["score"] < 50 else
                   f"score {c['score']} is under 60% of the leading cause ({round(top, 1)})")
            if any(e["to"] == k and e["leads"] for e in edges):
                why += "; it is downstream of a leading domain on a certified causal edge"
            ruled_out.append({"domain": k, "label": DOMAINS[k], "status": "CONTRIBUTING", "reason": "Not primary: " + why + "."})
        elif wait_coverage_pct == 0 and k != "BLOCKING_WAIT_CHAIN":
            ruled_out.append({"domain": k, "label": DOMAINS[k], "status": "NO DATA",
                              "reason": "No wait-statistics data was collected in this window, so this domain could "
                                        "not be evaluated. That is not evidence that it was healthy."})
        else:
            bits = [f"{share[k]:.1f}% of wait time"]
            if k == "BLOCKING_WAIT_CHAIN":
                bits.append("no blocking chain or deadlock captured")
            if k not in anchors:
                bits.append("no long-running query anchored here")
            ruled_out.append({"domain": k, "label": DOMAINS[k], "status": "RULED OUT",
                              "reason": "Ruled out: " + ", ".join(bits) + f" (score {round(score[k], 1)} < 15)."})

    # ---- verdict, or abstain -------------------------------------------------
    verdict = causes[0] if causes else None
    abstain = []
    if not verdict or verdict["score"] < 50 or verdict["role"] != "PRIMARY":
        abstain.append("no domain reached the PRIMARY evidence threshold")
    if evidence_coverage["status"] == "INSUFFICIENT":
        abstain.append(f"only {coverage_pct:.0f}% of the expected collections exist for this window")
    if abstain:
        verdict = {"domain": None, "display": "Inconclusive", "role": "INCONCLUSIVE", "confidence": None,
                   "score": round(top, 1) if causes else 0, "evidence_types": [],
                   "evidence": [f"Abstained: {'; '.join(abstain)}."] +
                               ([f"Strongest candidate: {causes[0]['display']} (score {causes[0]['score']})."] if causes else [])}
        findings.insert(0, {"kind": "INCONCLUSIVE", "severity": "MEDIUM",
                            "text": "The engine abstains from a root-cause verdict: " + "; ".join(abstain) +
                                    ". Collect more evidence (keep the collector running, widen the window) before acting."})
    elif evidence_coverage["status"] == "PARTIAL":
        findings.insert(0, {"kind": "PARTIAL_EVIDENCE", "severity": "MEDIUM",
                            "text": f"Only {coverage_pct:.0f}% of the expected collections exist for this window"
                                    + (f" (gaps: {', '.join(gaps[:3])})" if gaps else "") +
                                    ". The verdict stands, but domains with no data are unknown, not healthy."})

    narrative = []
    narrative.append(f"Between {begin_utc} and {end_utc} UTC on {d['server']}, "
                     + (f"the strongest cause is {verdict['display']} ({verdict['role']}/{verdict['confidence']})."
                        if verdict and verdict["role"] != "INCONCLUSIVE"
                        else "the engine abstains: " + "; ".join(abstain) + "."))
    if causes:
        narrative.append("Supported causes: " + "; ".join(f"{c['display']} {c['role']}/{c['confidence']} "
                                                          f"(score {c['score']}, evidence: {', '.join(c['evidence_types'])})"
                                                          for c in causes) + ".")
    narrative += [f["text"] for f in findings if f["severity"] == "HIGH"]
    if order:
        narrative.append("Where to start: " + " → ".join(f"({i}) {s}" for i, s in enumerate(order, 1)))
    narrative.append("Guardrail: no configuration change, KILL, plan forcing or index creation unless this evidence "
                     "and the matching plan support that specific change.")

    db_impact = None
    if database:
        import scope
        db_impact = scope.database_impact(d, database, verdict)
    return {
        "database_impact": db_impact,
        "source": d["source"], "engine": "RCA Command Center correlation engine v0.5 (deterministic)",
        "evidence_coverage": evidence_coverage, "ruled_out": ruled_out,
        "sequence": [{"domain": k, "label": DOMAINS[k], "first_seen_utc": t, "group": g}
                     for (t, k), g in zip(sequence, seq_groups)],
        "server": d["server"], "begin_utc": begin_utc, "end_utc": end_utc, "snapshots": len(snaps),
        "verdict": verdict, "causes": causes,
        "coverage": [{"key": k, "label": DOMAINS[k], "role": cov[k]["role"] if k in cov else None,
                      "confidence": cov[k]["confidence"] if k in cov else None, "supported": k in cov,
                      "score": round(score[k], 1), "causes": [DOMAINS[k]] if k in cov else []} for k in DOMAINS],
        "edges": edges, "findings": findings, "investigation_order": order,
        "top_waits": top_waits, "timeline": timeline,
        "head_blockers": head_list, "queries": query_list, "deadlocks": deadlocks, "narrative": narrative,
    }


def stored_plan(snapshot_id: int, session_id: int) -> dict:
    if demo_mode():
        xml = live_health.DEMO_PLAN.read_text(encoding="utf-8")
        return {"found": True, "plan_xml": xml, "analysis": plan_analyzer.analyze(xml, "stored")}
    r = _repo_query("""SELECT TOP (1) PlanXml, PlanKind FROM cc.LongRunning
                       WHERE SnapshotID = ? AND SessionID = ? AND PlanXml IS NOT NULL;""", int(snapshot_id), int(session_id))
    if not r:
        return {"found": False, "message": "No stored plan for that request."}
    return {"found": True, "plan_kind": r[0]["PlanKind"], "plan_xml": r[0]["PlanXml"],
            "analysis": plan_analyzer.analyze(r[0]["PlanXml"], "stored")}


def log_alert(kind: str, subject: str, result: str, ok: bool, body_html: str | None, inst_id: int | None = None):
    if demo_mode():
        return
    try:
        conn = db.get_connection("repo")
        try:
            conn.cursor().execute("""INSERT cc.AlertLog (Kind, Subject, Result, Ok, BodyHtml, InstanceID)
                                     VALUES (?, ?, ?, ?, ?, ?);""",
                                  kind, subject[:400], (result or "")[:1000], 1 if ok else 0, body_html, inst_id)
        finally:
            conn.close()
    except Exception:
        pass
