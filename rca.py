"""
RCA Command Center - read layer over the Agentic AI RCA Toolkit (v0.2)
SQL-IT-Tech Solutions | Louis Achungo

What this module does
  * Reads the certified evidence the RCA Toolkit already persisted in its
    repository database (dbamaint by default).  READ-ONLY: SELECT statements
    plus the presentation-only renderer dbo.usp_RCA_RenderHTMLReport.
  * Shapes one incident into a single model: verdict, every supported cause,
    the arbitration ranking, seven-domain coverage, the certified causal
    topology, transaction/parameter/plan lineage and blocking/CPU/memory
    evidence.
  * Adds a deterministic CORRELATION layer on top: which certified causal
    edges are active in this window, which causes share one execution, whether
    the winning execution is a blocked victim, parameter divergence, and an
    investigation order.  It never overrides the engine's verdict.

What it never does
  * No capture is started, no XE session or Agent job is touched, no detector,
    threshold, causal edge or arbitration rule is changed.

Sources
  sql  -> live repository database (RCA_SQL_* settings in .env)
  demo -> sanitized fixtures built from certified captures 93 and 95
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import db

BASE_DIR = Path(__file__).resolve().parent
FIXTURE_PATH = BASE_DIR / "fixtures" / "rca_demo_captures.json"

# --------------------------------------------------------------------------
# Constants mirrored from the certified toolkit (no new causal claims)
# --------------------------------------------------------------------------
DOMAINS = [
    ("CPU_SCHEDULER", "CPU / Scheduler"),
    ("BLOCKING_WAIT_CHAIN", "Blocking / Wait chain"),
    ("IO_STORAGE_LATENCY", "I/O / Storage"),
    ("MEMORY_PRESSURE", "Memory pressure"),
    ("TEMPDB_PRESSURE", "TempDB pressure"),
    ("TRANSACTION_LOG_PRESSURE", "Transaction log"),
    ("CONNECTIVITY_PRESSURE", "Connectivity"),
]
DOMAIN_LABEL = dict(DOMAINS)

# Certified in SCRIPT 110L v1.3 (edges certified by scripts 109B and 110B-110F).
CAUSAL_TOPOLOGY = [
    ("CPU_SCHEDULER", "IO_STORAGE_LATENCY", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "IO_STORAGE_LATENCY", "CERTIFIED_CAUSAL"),
    ("CPU_SCHEDULER", "MEMORY_PRESSURE", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "MEMORY_PRESSURE", "CERTIFIED_CAUSAL"),
    ("CPU_SCHEDULER", "TEMPDB_PRESSURE", "CERTIFIED_CAUSAL"),
    ("BLOCKING_WAIT_CHAIN", "TEMPDB_PRESSURE", "CERTIFIED_CAUSAL"),
    ("IO_STORAGE_LATENCY", "TEMPDB_PRESSURE", "REFERENCE_ONLY"),
]

ROLE_ORDER = {"PRIMARY": 1, "CONTRIBUTING": 2}
CONF_ORDER = {"HIGH": 1, "MEDIUM": 2, "LOW": 3}


def domain_for_category(category: str | None) -> str | None:
    """Same mapping the certified HTML renderer (111N v1.3) uses for coverage."""
    if not category:
        return None
    c = category.upper()
    if "SPILL" in c:
        return "TEMPDB_PRESSURE"
    if c.startswith("CPU_SCHEDULER"):
        return "CPU_SCHEDULER"
    if c in DOMAIN_LABEL:
        return c
    return None


# --------------------------------------------------------------------------
# Value cleaning
# --------------------------------------------------------------------------
def _clean(v):
    if isinstance(v, datetime):
        return v.isoformat(sep=" ", timespec="milliseconds")
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, (bytes, bytearray)):
        return "0x" + v.hex().upper()
    return v


def _rows(cursor) -> list[dict]:
    if cursor.description is None:
        return []
    cols = [c[0] for c in cursor.description]
    return [{k: _clean(v) for k, v in zip(cols, r)} for r in cursor.fetchall()]


# --------------------------------------------------------------------------
# SQL provider (read-only)
# --------------------------------------------------------------------------
class SqlProvider:
    name = "sql"

    def __init__(self):
        self.conn = db.get_connection("rca")
        self.cur = self.conn.cursor()
        self.cur.execute("SET LOCK_TIMEOUT 5000; SET DEADLOCK_PRIORITY LOW;")

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def q(self, sql: str, *params) -> list[dict]:
        self.cur.execute(sql, *params)
        return _rows(self.cur)

    def q1(self, sql: str, *params) -> dict | None:
        r = self.q(sql, *params)
        return r[0] if r else None

    # ---- captures -------------------------------------------------------
    def captures(self, database: str | None, limit: int) -> list[dict]:
        base = """
            SELECT TOP (?) c.CaptureRunID, c.TargetDatabase, c.CaptureReason,
                   c.StartTimeUTC, c.EndTimeUTC, c.CaptureStatus{extra}
            FROM dbo.RCA_CaptureRun AS c
            {join}
            WHERE (? IS NULL OR c.TargetDatabase = ?)
            ORDER BY c.CaptureRunID DESC;"""
        try:
            return self.q(base.format(
                extra=", s.PrimaryCauseDisplayName, s.PrimaryConfidence, s.ArbitrationStatus, s.SupportedCauseCount",
                join="LEFT JOIN dbo.vw_RCA_CrossDomainCauseSummary AS s ON s.CaptureRunID = c.CaptureRunID"),
                limit, database, database)
        except Exception:
            return self.q(base.format(extra="", join=""), limit, database, database)

    def find_capture(self, database: str, begin_local: str, end_local: str, tz: str) -> dict | None:
        # Same selection rule as the certified historical front door (111F v1.1),
        # executed as a plain SELECT so nothing is started or changed.
        return self.q1("""
            DECLARE @b datetime2(3) = CONVERT(datetime2(3), (CONVERT(datetime2(0), ?) AT TIME ZONE ?) AT TIME ZONE 'UTC');
            DECLARE @e datetime2(3) = CONVERT(datetime2(3), (CONVERT(datetime2(0), ?) AT TIME ZONE ?) AT TIME ZONE 'UTC');
            SELECT TOP (1) CaptureRunID, TargetDatabase, CaptureReason, StartTimeUTC, EndTimeUTC, CaptureStatus,
                   RequestedBeginUTC = @b, RequestedEndUTC = @e
            FROM dbo.RCA_CaptureRun
            WHERE TargetDatabase = ? AND CaptureStatus = 'ANALYZED'
              AND StartTimeUTC <= @b AND EndTimeUTC >= @e
            ORDER BY CASE WHEN CaptureReason LIKE N'RCA V1 BUSINESS HOURS COLLECTOR%' THEN 0 ELSE 1 END,
                     DATEDIFF_BIG(millisecond, StartTimeUTC, EndTimeUTC), CaptureRunID DESC;""",
            begin_local, tz, end_local, tz, database)

    def latest_capture_id(self, database: str | None) -> int | None:
        r = self.q1("""
            SELECT TOP (1) CaptureRunID FROM dbo.RCA_CaptureRun
            WHERE CaptureStatus IN ('ANALYZED','STOPPED') AND (? IS NULL OR TargetDatabase = ?)
            ORDER BY COALESCE(EndTimeUTC, StartTimeUTC) DESC, CaptureRunID DESC;""", database, database)
        return r["CaptureRunID"] if r else None

    # ---- incident sections ---------------------------------------------
    def capture(self, cid):
        return self.q1("""SELECT CaptureRunID, TargetDatabase, CaptureReason, StartTimeUTC, EndTimeUTC, CaptureStatus
                          FROM dbo.RCA_CaptureRun WHERE CaptureRunID = ?;""", cid)

    def summary(self, cid):
        return self.q1("SELECT * FROM dbo.vw_RCA_CrossDomainCauseSummary WHERE CaptureRunID = ?;", cid)

    def final_causes(self, cid):
        return self.q("SELECT * FROM dbo.vw_RCA_FinalCauseCandidates WHERE CaptureRunID = ?;", cid)

    def ranking(self, cid):
        return self.q("""SELECT * FROM dbo.vw_RCA_CrossDomainCauseRanking WHERE CaptureRunID = ?
                         ORDER BY ArbitrationRank;""", cid)

    def blocking(self, cid):
        return self.q("""SELECT * FROM dbo.RCA_BlockingEvidence WHERE CaptureRunID = ?
                         ORDER BY HeadBlockerSessionID, VictimSessionID, BlockingEvidenceID;""", cid)

    def cpu(self, cid):
        return self.q("""SELECT c.*, e.SubmittedCommand AS ExecSubmittedCommand,
                                p.PlanEvidenceID AS LinkedPlanEvidenceID
                         FROM dbo.RCA_CPUSchedulerEvidence AS c
                         LEFT JOIN dbo.RCA_ExecutionEvidence AS e
                           ON e.CaptureRunID = c.CaptureRunID AND e.ExecutionEvidenceID = c.PrimaryExecutionEvidenceID
                         OUTER APPLY (SELECT TOP (1) pe.PlanEvidenceID FROM dbo.RCA_PlanEvidence AS pe
                                      WHERE pe.CaptureRunID = c.CaptureRunID
                                        AND pe.LinkedExecutionEvidenceID = c.PrimaryExecutionEvidenceID
                                        AND pe.ActualExecutionPlanXML IS NOT NULL
                                      ORDER BY pe.PlanEvidenceID) AS p
                         WHERE c.CaptureRunID = ? ORDER BY c.CPUSchedulerEvidenceID;""", cid)

    def memory(self, cid):
        return self.q("""SELECT * FROM dbo.RCA_MemoryPressureEvidence WHERE CaptureRunID = ?
                         ORDER BY MemoryPressureEvidenceID;""", cid)

    def execution(self, cid, eid):
        ex = self.q1("""SELECT ExecutionEvidenceID, SessionID, DatabaseName, EventTimeUTC, SubmittedCommand,
                               ParameterText, HostName, ProgramName, LoginName, CPUms, DurationMs, LogicalReads
                        FROM dbo.RCA_ExecutionEvidence WHERE CaptureRunID = ? AND ExecutionEvidenceID = ?;""", cid, eid)
        if not ex:
            return None
        plan = self.q1("""SELECT TOP (1) PlanEvidenceID FROM dbo.RCA_PlanEvidence
                          WHERE CaptureRunID = ? AND LinkedExecutionEvidenceID = ? AND ActualExecutionPlanXML IS NOT NULL
                          ORDER BY PlanEvidenceID;""", cid, eid)
        pid = plan["PlanEvidenceID"] if plan else None
        params, findings = [], []
        if pid is not None:
            params = self.q("""SELECT ParameterName, ParameterDataType, ParameterRuntimeValue, ParameterCompiledValue
                               FROM dbo.RCA_RuntimeParameter WHERE CaptureRunID = ? AND PlanEvidenceID = ?
                               ORDER BY RuntimeParameterID;""", cid, pid)
            findings = self.q("""SELECT TOP (10) Severity, FindingType, FindingText, RecommendedAction
                                 FROM dbo.RCA_PlanFinding WHERE CaptureRunID = ? AND PlanEvidenceID = ?
                                 ORDER BY CASE Severity WHEN N'HIGH' THEN 1 WHEN N'MEDIUM' THEN 2 ELSE 3 END,
                                          PlanFindingID;""", cid, pid)
        ex["PlanEvidenceID"] = pid
        ex["Parameters"] = params
        ex["Findings"] = findings
        return ex

    def winner_plan_fallback(self, cid):
        r = self.q1("""SELECT TOP (1) ImpactedExecutionEvidenceID FROM dbo.vw_RCA_FinalCauseCandidates
                       WHERE CaptureRunID = ? AND RootCauseRole = N'PRIMARY' AND ImpactedExecutionEvidenceID IS NOT NULL
                       ORDER BY ImpactedExecutionEvidenceID;""", cid)
        return r["ImpactedExecutionEvidenceID"] if r else None

    def example_execution_id(self, cid, database, winner_eid):
        # Same rule as the certified renderer: direct plan linkage, richest parameter set.
        r = self.q1("""
            SELECT TOP (1) p.LinkedExecutionEvidenceID
            FROM dbo.RCA_PlanEvidence AS p
            JOIN dbo.RCA_ExecutionEvidence AS e
              ON e.CaptureRunID = p.CaptureRunID AND e.ExecutionEvidenceID = p.LinkedExecutionEvidenceID
            CROSS APPLY (SELECT ParameterCount = COUNT_BIG(*) FROM dbo.RCA_RuntimeParameter AS rp
                         WHERE rp.CaptureRunID = p.CaptureRunID AND rp.PlanEvidenceID = p.PlanEvidenceID) AS pc
            WHERE p.CaptureRunID = ? AND e.DatabaseName = ? AND p.ActualExecutionPlanXML IS NOT NULL
              AND pc.ParameterCount > 0
            ORDER BY CASE WHEN p.LinkedExecutionEvidenceID = ? THEN 0 ELSE 1 END,
                     pc.ParameterCount DESC, p.PlanEvidenceID;""", cid, database, winner_eid)
        return r["LinkedExecutionEvidenceID"] if r else None

    def plan_xml(self, cid, pid) -> str | None:
        r = self.q1("""SELECT CAST(ActualExecutionPlanXML AS nvarchar(max)) AS PlanXml
                       FROM dbo.RCA_PlanEvidence WHERE CaptureRunID = ? AND PlanEvidenceID = ?;""", cid, pid)
        return r["PlanXml"] if r else None

    def report_html(self, cid) -> str | None:
        # Presentation-only procedure: returns one SELECT with the HTML document.
        self.cur.execute("EXEC dbo.usp_RCA_RenderHTMLReport @CaptureRunID = ?;", cid)
        while self.cur.description is None:
            if not self.cur.nextset():
                return None
        row = self.cur.fetchone()
        return row[0] if row else None


# --------------------------------------------------------------------------
# Demo provider (sanitized fixtures from certified captures)
# --------------------------------------------------------------------------
class DemoProvider:
    name = "demo"

    def __init__(self):
        self.data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        self.caps = {int(k): v for k, v in self.data["captures"].items()}

    def close(self):
        pass

    def captures(self, database, limit):
        out = []
        for cid in sorted(self.caps, reverse=True):
            c = self.caps[cid]
            if database and c["capture"]["TargetDatabase"].lower() != database.lower():
                continue
            s = c.get("summary") or {}
            out.append({**c["capture"],
                        "PrimaryCauseDisplayName": s.get("PrimaryCauseDisplayName"),
                        "PrimaryConfidence": s.get("PrimaryConfidence"),
                        "ArbitrationStatus": s.get("ArbitrationStatus"),
                        "SupportedCauseCount": s.get("SupportedCauseCount")})
        return out[:limit]

    def find_capture(self, database, begin_local, end_local, tz):
        return None  # time-window resolution needs the live repository

    def latest_capture_id(self, database):
        caps = self.captures(database, 1)
        return caps[0]["CaptureRunID"] if caps else None

    def _c(self, cid):
        return self.caps.get(int(cid)) or {}

    def capture(self, cid):
        return self._c(cid).get("capture")

    def summary(self, cid):
        return self._c(cid).get("summary")

    def final_causes(self, cid):
        return self._c(cid).get("final_causes", [])

    def ranking(self, cid):
        return self._c(cid).get("ranking", [])

    def blocking(self, cid):
        return self._c(cid).get("blocking", [])

    def cpu(self, cid):
        return self._c(cid).get("cpu", [])

    def memory(self, cid):
        return self._c(cid).get("memory", [])

    def execution(self, cid, eid):
        ex = self._c(cid).get("executions", {}).get(str(eid))
        if not ex:
            return None
        ex = dict(ex)
        ex.setdefault("Parameters", [])
        ex.setdefault("Findings", [])
        ex.setdefault("PlanEvidenceID", None)
        return ex

    def winner_plan_fallback(self, cid):
        for c in self.final_causes(cid):
            if c.get("RootCauseRole") == "PRIMARY" and c.get("ImpactedExecutionEvidenceID") is not None:
                return c["ImpactedExecutionEvidenceID"]
        return None

    def example_execution_id(self, cid, database, winner_eid):
        return self._c(cid).get("example_execution_id")

    def plan_xml(self, cid, pid):
        return None

    def report_html(self, cid):
        return None


def open_provider():
    return SqlProvider() if db.rca_source() == "sql" else DemoProvider()


# --------------------------------------------------------------------------
# Shaping
# --------------------------------------------------------------------------
def _txn_card(raw: dict | None, label: str) -> dict | None:
    if not raw:
        return None
    params = []
    for p in raw.get("Parameters") or []:
        rt, cp = p.get("ParameterRuntimeValue"), p.get("ParameterCompiledValue")
        params.append({
            "name": p.get("ParameterName"),
            "type": p.get("ParameterDataType"),
            "runtime": rt,
            "compiled": cp,
            "differs": rt is not None and cp is not None and str(rt) != str(cp),
        })
    sql_text = raw.get("SubmittedCommand") or raw.get("ParameterText")
    return {
        "label": label,
        "execution_id": raw.get("ExecutionEvidenceID"),
        "session_id": raw.get("SessionID"),
        "database": raw.get("DatabaseName"),
        "event_utc": raw.get("EventTimeUTC"),
        "host": raw.get("HostName"),
        "program": raw.get("ProgramName"),
        "login": raw.get("LoginName"),
        "cpu_ms": raw.get("CPUms"),
        "duration_ms": raw.get("DurationMs"),
        "logical_reads": raw.get("LogicalReads"),
        "sql": sql_text,
        "plan_id": raw.get("PlanEvidenceID"),
        "parameters": params,
        "parameter_divergence": [p["name"] for p in params if p["differs"]],
        "findings": [{"severity": f.get("Severity"), "type": f.get("FindingType"),
                      "text": f.get("FindingText"), "action": f.get("RecommendedAction")}
                     for f in raw.get("Findings") or []],
    }


def _cause(row: dict) -> dict:
    return {
        "role": row.get("RootCauseRole"),
        "category": row.get("CauseCategory"),
        "display": row.get("CauseDisplayName"),
        "confidence": row.get("Confidence"),
        "domain": domain_for_category(row.get("CauseCategory")),
        "execution_id": row.get("ImpactedExecutionEvidenceID"),
        "head_blocker_session_id": row.get("HeadBlockerSessionID"),
        "impacted_requests": row.get("ImpactedRequestCount"),
        "blocking_depth": row.get("BlockingDepth"),
        "max_wait_ms": row.get("MaxObservedWaitMs"),
        "evidence_count": row.get("EvidenceCount"),
        "evidence": row.get("PrimaryEvidence"),
        "action": row.get("RecommendedAction"),
        "correlation_key": row.get("CorrelationKey"),
        "duration_ratio": row.get("DurationRatio"),
        "cpu_ratio": row.get("CPURatio"),
        "read_ratio": row.get("LogicalReadRatio"),
    }


def _coverage(causes: list[dict]) -> list[dict]:
    out = []
    for key, label in DOMAINS:
        hits = [c for c in causes if c["domain"] == key]
        hits.sort(key=lambda c: (ROLE_ORDER.get(c["role"], 9), CONF_ORDER.get(c["confidence"], 9)))
        best = hits[0] if hits else None
        out.append({
            "key": key, "label": label,
            "role": best["role"] if best else None,
            "confidence": best["confidence"] if best else None,
            "causes": [c["display"] for c in hits],
            "supported": bool(best),
        })
    return out


def correlate(causes, coverage, summary, winner, example, blocking, memory) -> dict:
    """Deterministic correlation over the engine's own verdicts. Adds no new verdicts."""
    cov = {d["key"]: d for d in coverage}
    status = (summary or {}).get("ArbitrationStatus") or ""
    findings, edges, upstream_first = [], [], []

    for up, down, cls in CAUSAL_TOPOLOGY:
        u, d = cov[up], cov[down]
        active = u["supported"] and d["supported"]
        edges.append({"from": up, "to": down, "classification": cls, "active": active,
                      "from_role": u["role"], "to_role": d["role"], "leads": False})
        if not active:
            continue
        if cls == "CERTIFIED_CAUSAL":
            # Upstream leads only when its own verdict is at least as strong as the downstream one.
            strong = (ROLE_ORDER.get(u["role"], 9), CONF_ORDER.get(u["confidence"], 9)) <= \
                     (ROLE_ORDER.get(d["role"], 9), CONF_ORDER.get(d["confidence"], 9)) or \
                     (u["role"] == "PRIMARY" and d["role"] != "PRIMARY")
            edges[-1]["leads"] = strong
            if strong:
                if up not in upstream_first:
                    upstream_first.append(up)
                txt = (f"Certified causal edge active: {DOMAIN_LABEL[up]} ({u['role']}/{u['confidence']}) → "
                       f"{DOMAIN_LABEL[down]} ({d['role']}/{d['confidence']}). The {DOMAIN_LABEL[down].lower()} "
                       f"evidence is consistent with being downstream of {DOMAIN_LABEL[up].lower()}.")
                if d["role"] == "PRIMARY" and u["role"] == "PRIMARY" and "MULTIPLE_PRIMARY" in status:
                    txt += (f" Both are PRIMARY and arbitration requested review, so investigate "
                            f"{DOMAIN_LABEL[up].lower()} first and re-check {DOMAIN_LABEL[down].lower()} after it is resolved.")
                findings.append({"kind": "CAUSAL_EDGE", "severity": "HIGH", "text": txt})
            else:
                findings.append({"kind": "CAUSAL_EDGE_CONTEXT", "severity": "INFO",
                                 "text": (f"Certified edge {DOMAIN_LABEL[up]} → {DOMAIN_LABEL[down]} is present, but the "
                                          f"upstream evidence ({u['role']}/{u['confidence']}) is weaker than the downstream "
                                          f"verdict ({d['role']}/{d['confidence']}). Treated as context, not as the lead.")})
        else:
            findings.append({"kind": "REFERENCE_ONLY", "severity": "MEDIUM",
                             "text": (f"{DOMAIN_LABEL[up]} and {DOMAIN_LABEL[down]} are both supported, but this "
                                      f"relationship is REFERENCE-ONLY in the certified topology. Do not assume "
                                      f"{DOMAIN_LABEL[up].lower()} caused {DOMAIN_LABEL[down].lower()} without more evidence.")})

    # Same execution anchoring more than one cause
    by_exec: dict = {}
    for c in causes:
        if c["execution_id"] is not None:
            by_exec.setdefault(c["execution_id"], []).append(c)
    for eid, group in by_exec.items():
        if len(group) > 1:
            names = ", ".join(f"{g['display']} ({g['role']})" for g in group)
            findings.append({"kind": "SHARED_EXECUTION", "severity": "HIGH",
                             "text": f"One execution ({eid}) anchors {len(group)} causes: {names}. "
                                     f"One query explains several symptoms, so tune it once rather than chasing each symptom."})

    # Engine-stated upstream precedence inside evidence summaries
    for m in memory or []:
        mt = re.search(r"stronger upstream cause=([A-Z_]+)", m.get("EvidenceSummary") or "")
        if mt:
            findings.append({"kind": "ENGINE_PRECEDENCE", "severity": "MEDIUM",
                             "text": f"The memory detector itself recorded a stronger upstream cause: {mt.group(1)}. "
                                     f"Memory verdict is {m.get('RootCauseRole')}/{m.get('Confidence')} "
                                     f"({m.get('PressureSubtype')}); do not change max server memory from this window."})

    # Blocking blast radius and winner position in the chain
    blast = None
    if blocking:
        heads = sorted({b.get("HeadBlockerSessionID") for b in blocking if b.get("HeadBlockerSessionID") is not None})
        victims = {b.get("VictimSessionID") for b in blocking}
        max_wait = max((b.get("WaitDurationMs") or 0) for b in blocking)
        depth = max((b.get("BlockingDepth") or 0) for b in blocking)
        blast = {"head_blockers": heads, "victim_sessions": len(victims),
                 "max_wait_ms": max_wait, "max_depth": depth}
        findings.append({"kind": "BLAST_RADIUS", "severity": "HIGH",
                         "text": f"Blocking blast radius: head blocker session(s) {', '.join(map(str, heads))} held "
                                 f"{len(victims)} victim session(s); longest wait {max_wait/1000:.1f}s; max depth {depth}."})
        if winner and winner.get("session_id") is not None:
            ws = winner["session_id"]
            if ws in heads:
                findings.append({"kind": "WINNER_IS_HEAD", "severity": "HIGH",
                                 "text": f"The winning execution's session {ws} is the head blocker."})
            elif ws in victims:
                hb = sorted({b.get("HeadBlockerSessionID") for b in blocking if b.get("VictimSessionID") == ws})
                findings.append({"kind": "WINNER_IS_VICTIM", "severity": "HIGH",
                                 "text": f"The winning execution ({winner['execution_id']}, session {ws}) is a BLOCKED "
                                         f"VICTIM of head blocker {', '.join(map(str, hb))}. Its long duration is waiting "
                                         f"time, not work: fix the blocker's transaction, not the victim's query."})

    # Lineage transparency: summary anchor session vs the execution's own session
    if summary and winner:
        ps = summary.get("PrimarySessionID")
        if ps is not None and winner.get("session_id") is not None and ps != winner["session_id"]:
            findings.append({"kind": "LINEAGE_NOTE", "severity": "INFO",
                             "text": f"Arbitration anchors session {ps}; execution {winner['execution_id']} belongs to "
                                     f"session {winner['session_id']}. Both are shown as recorded, without substitution."})

    # Engine-internal winner (e.g. automatic statistics update)
    if winner and winner.get("sql") and "StatMan(" in winner["sql"]:
        findings.append({"kind": "SYSTEM_STATEMENT", "severity": "MEDIUM",
                         "text": f"The winning execution ({winner['execution_id']}) is SQL Server's own statistics "
                                 f"update (StatMan), not application code. The spill happened while statistics were being "
                                 f"refreshed during the window: review when auto-update statistics fires on this table "
                                 f"before tuning application queries or memory."})

    # Parameter divergence
    for card in (winner, example):
        if card and card["parameter_divergence"]:
            findings.append({"kind": "PARAMETER_DIVERGENCE", "severity": "MEDIUM",
                             "text": f"Execution {card['execution_id']} ran with runtime values that differ from the "
                                     f"compiled values for {', '.join(card['parameter_divergence'])}. The plan was "
                                     f"optimized for different inputs: check parameter sensitivity and data skew."})

    # Investigation order
    order = []
    upstream_first.sort(key=lambda k: (ROLE_ORDER.get(cov[k]["role"], 9), CONF_ORDER.get(cov[k]["confidence"], 9)))
    for key in upstream_first:
        order.append(f"{DOMAIN_LABEL[key]}: certified upstream of another supported domain in this window.")
    for c in sorted(causes, key=lambda c: (ROLE_ORDER.get(c["role"], 9), CONF_ORDER.get(c["confidence"], 9))):
        if c["domain"] in upstream_first:
            continue
        line = f"{c['display']} ({c['role']}/{c['confidence']})"
        if line not in order:
            order.append(line)

    unsupported = [d["label"] for d in coverage if not d["supported"]]
    return {"findings": findings, "edges": edges, "investigation_order": order,
            "blast_radius": blast, "unsupported_domains": unsupported}


def narrative(inc: dict) -> list[str]:
    v, cap, cor = inc["verdict"], inc["capture"], inc["correlation"]
    out = []
    if v.get("cause"):
        out.append(f"For {cap['database']} between {cap['start_utc']} and {cap['end_utc']} UTC, the RCA engine's "
                   f"top-ranked cause is {v['cause']} ({v.get('confidence')}). Arbitration status: "
                   f"{(v.get('arbitration_status') or '').replace('_', ' ').lower()}.")
    else:
        out.append(f"No supported primary cause was established for {cap['database']} in this window.")
    prim = [c for c in inc["causes"] if c["role"] == "PRIMARY"]
    contrib = [c for c in inc["causes"] if c["role"] == "CONTRIBUTING"]
    if prim or contrib:
        out.append(f"{len(prim)} PRIMARY and {len(contrib)} CONTRIBUTING cause(s) survived arbitration: "
                   + "; ".join(f"{c['display']} ({c['role']}/{c['confidence']})" for c in prim + contrib) + ".")
    for f in cor["findings"]:
        if f["kind"] in ("CAUSAL_EDGE", "WINNER_IS_VICTIM", "WINNER_IS_HEAD", "SHARED_EXECUTION", "BLAST_RADIUS"):
            out.append(f["text"])
    if cor["investigation_order"]:
        out.append("Where to start: " + " → ".join(f"({i}) {s}" for i, s in enumerate(cor["investigation_order"], 1)))
    if cor["unsupported_domains"]:
        out.append("Not supported as causal in this window: " + ", ".join(cor["unsupported_domains"]) +
                   ". That does not mean those subsystems were idle.")
    out.append("Guardrail: no MAXDOP, memory, TempDB, log, index or statistics change unless the captured evidence "
               "and matching plan support that specific change.")
    return out


def get_incident(capture_id: int | None = None, database: str | None = None) -> dict:
    p = open_provider()
    try:
        cid = capture_id if capture_id is not None else p.latest_capture_id(database)
        if cid is None:
            return {"source": p.name, "error": "NO_CAPTURE",
                    "message": "No completed RCA capture was found" + (f" for {database}." if database else ".")}
        cap = p.capture(cid)
        if not cap:
            return {"source": p.name, "error": "INVALID_CAPTURE", "message": f"CaptureRunID {cid} was not found."}

        sections_error = {}

        def safe(name, fn, default):
            try:
                return fn()
            except Exception as exc:  # one missing object must not hide the rest
                sections_error[name] = f"{type(exc).__name__}: {exc}"
                return default

        summary = safe("summary", lambda: p.summary(cid), None)
        causes_raw = safe("final_causes", lambda: p.final_causes(cid), [])
        ranking_raw = safe("ranking", lambda: p.ranking(cid), [])
        blocking = safe("blocking", lambda: p.blocking(cid), [])
        cpu = safe("cpu", lambda: p.cpu(cid), [])
        memory = safe("memory", lambda: p.memory(cid), [])

        causes = sorted((_cause(r) for r in causes_raw),
                        key=lambda c: (ROLE_ORDER.get(c["role"], 9), c["display"] or ""))
        coverage = _coverage(causes)

        winner_eid = (summary or {}).get("PrimaryExecutionEvidenceID")
        if winner_eid is None:
            winner_eid = safe("winner", lambda: p.winner_plan_fallback(cid), None)
        winner = _txn_card(safe("winner", lambda: p.execution(cid, winner_eid), None), "Final winner transaction") \
            if winner_eid is not None else None

        ex_eid = safe("example", lambda: p.example_execution_id(cid, cap["TargetDatabase"], winner_eid), None)
        example = None
        if ex_eid is not None and (ex_eid != winner_eid or (winner and winner["plan_id"] is None)):
            example = _txn_card(safe("example", lambda: p.execution(cid, ex_eid), None),
                                "Captured query with runtime parameters and matching plan")

        ranking = [{
            "rank": r.get("ArbitrationRank"), "category": r.get("CauseCategory"),
            "display": r.get("CauseDisplayName"), "role": r.get("RootCauseRole"),
            "confidence": r.get("Confidence"), "priority_score": r.get("PriorityScore"),
            "evidence_count": r.get("EvidenceCount"), "correlation_key": r.get("CorrelationKey"),
            "evidence": r.get("PrimaryEvidence"), "action": r.get("RecommendedAction"),
            "domain": domain_for_category(r.get("CauseCategory")),
        } for r in ranking_raw]

        reason = cap.get("CaptureReason") or ""
        inc = {
            "source": p.name,
            "capture": {
                "id": cap["CaptureRunID"], "database": cap["TargetDatabase"], "reason": reason,
                "start_utc": cap.get("StartTimeUTC"), "end_utc": cap.get("EndTimeUTC"),
                "status": cap.get("CaptureStatus"),
                "telemetry_scope": "SEVEN_DOMAIN_BUSINESS_HOURS"
                if reason.startswith("RCA V1 BUSINESS HOURS COLLECTOR") else "LEGACY_OR_TEST_CAPTURE",
            },
            "verdict": {
                "cause": (summary or {}).get("PrimaryCauseDisplayName"),
                "category": (summary or {}).get("PrimaryCauseCategory"),
                "confidence": (summary or {}).get("PrimaryConfidence"),
                "arbitration_status": (summary or {}).get("ArbitrationStatus"),
                "primary_execution_id": (summary or {}).get("PrimaryExecutionEvidenceID"),
                "primary_session_id": (summary or {}).get("PrimarySessionID"),
                "supported_cause_count": (summary or {}).get("SupportedCauseCount"),
                "primary_cause_count": (summary or {}).get("PrimaryCauseCount"),
            },
            "causes": causes,
            "ranking": ranking,
            "coverage": coverage,
            "winner": winner,
            "example": example,
            "blocking": [{
                "head": b.get("HeadBlockerSessionID"), "victim": b.get("VictimSessionID"),
                "victim_execution_id": b.get("VictimExecutionEvidenceID"), "wait_type": b.get("WaitType"),
                "wait_ms": b.get("WaitDurationMs"), "depth": b.get("BlockingDepth"),
                "samples": b.get("SampleCount"), "victim_sql": b.get("VictimStatement"),
                "head_sql": b.get("HeadBlockerStatement") or b.get("BlockerStatement"),
            } for b in blocking],
            "cpu": [{
                "role": c.get("RootCauseRole"), "confidence": c.get("Confidence"),
                "execution_id": c.get("PrimaryExecutionEvidenceID"),
                "peak_cpu": c.get("PeakSqlCpuPercent"), "avg_cpu": c.get("AvgSqlCpuPercent"),
                "peak_runnable": c.get("PeakRunnableTasks"), "avg_runnable": c.get("AvgRunnableTasks"),
                "executions": c.get("CapturedExecutionCount"), "top_share": c.get("TopExecutionCPUSharePercent"),
                "sql": c.get("ExecSubmittedCommand") or c.get("PrimaryStatement"),
                "plan_id": c.get("LinkedPlanEvidenceID"), "action": c.get("RecommendedAction"),
            } for c in cpu],
            "memory": [{
                "subtype": m.get("PressureSubtype"), "role": m.get("RootCauseRole"), "confidence": m.get("Confidence"),
                "bchr_min": m.get("MinBufferCacheHitRatio"), "bchr_avg": m.get("AvgBufferCacheHitRatio"),
                "ple_min": m.get("MinPLESeconds"), "ple_avg": m.get("AvgPLESeconds"),
                "grants_pending": m.get("PeakMemoryGrantsPending"),
                "min_available_mb": m.get("MinAvailablePhysicalMemoryMB"),
                "target_deficit_mb": m.get("MaxTargetMemoryDeficitMB"),
                "summary": m.get("EvidenceSummary"), "action": m.get("RecommendedAction"),
            } for m in memory],
            "section_errors": sections_error,
        }
        inc["correlation"] = correlate(causes, coverage, summary, winner, example, blocking, memory)
        inc["narrative"] = narrative(inc)
        return inc
    finally:
        p.close()


def list_captures(database: str | None = None, limit: int = 25) -> dict:
    p = open_provider()
    try:
        rows = p.captures(database, int(limit))
        return {"source": p.name, "captures": [{
            "id": r["CaptureRunID"], "database": r["TargetDatabase"], "reason": r.get("CaptureReason"),
            "start_utc": r.get("StartTimeUTC"), "end_utc": r.get("EndTimeUTC"), "status": r.get("CaptureStatus"),
            "primary_cause": r.get("PrimaryCauseDisplayName"), "confidence": r.get("PrimaryConfidence"),
            "arbitration_status": r.get("ArbitrationStatus"), "supported_causes": r.get("SupportedCauseCount"),
        } for r in rows]}
    finally:
        p.close()


def find_capture(database: str, begin_local: str, end_local: str, tz: str | None = None) -> dict:
    import os
    tz = tz or os.getenv("RCA_TIMEZONE", "Eastern Standard Time")
    p = open_provider()
    try:
        r = p.find_capture(database, begin_local, end_local, tz)
        if not r:
            return {"source": p.name, "found": False, "database": database, "begin_local": begin_local,
                    "end_local": end_local, "timezone": tz,
                    "message": "No analyzed capture for this database covers the complete requested window."
                    if p.name == "sql" else "Time-window lookup needs the live RCA repository (demo mode)."}
        return {"source": p.name, "found": True, "capture_id": r["CaptureRunID"], "database": r["TargetDatabase"],
                "capture_start_utc": r["StartTimeUTC"], "capture_end_utc": r["EndTimeUTC"],
                "requested_begin_utc": r.get("RequestedBeginUTC"), "requested_end_utc": r.get("RequestedEndUTC"),
                "timezone": tz, "reason": r.get("CaptureReason")}
    finally:
        p.close()


def get_execution(capture_id: int, execution_id: int) -> dict:
    p = open_provider()
    try:
        card = _txn_card(p.execution(capture_id, execution_id), f"Execution {execution_id}")
        if not card:
            return {"source": p.name, "found": False,
                    "message": f"Execution {execution_id} has no evidence row in capture {capture_id}"
                               + (" (not included in the demo fixture)." if p.name == "demo" else ".")}
        return {"source": p.name, "found": True, "capture_id": capture_id, "execution": card}
    finally:
        p.close()


def get_plan_xml(capture_id: int, plan_id: int) -> str | None:
    p = open_provider()
    try:
        return p.plan_xml(capture_id, plan_id)
    finally:
        p.close()


def get_report_html(capture_id: int) -> str | None:
    p = open_provider()
    try:
        return p.report_html(capture_id)
    finally:
        p.close()


def status() -> dict:
    src = db.rca_source()
    info = {"source": src, "configured": db.rca_configured()}
    if src == "sql":
        try:
            p = SqlProvider()
            r = p.q1("SELECT DB_NAME() AS db, @@SERVERNAME AS server, "
                     "(SELECT COUNT(*) FROM dbo.RCA_CaptureRun) AS captures;")
            p.close()
            info.update({"ok": True, "server": r["server"], "database": r["db"], "captures": r["captures"]})
        except Exception as exc:
            info.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    else:
        info.update({"ok": True, "server": "demo fixtures",
                     "database": "sanitized certified captures 93 and 95"})
    return info


if __name__ == "__main__":
    import sys
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print(json.dumps(status(), indent=2, default=str))
    cid = int(sys.argv[1]) if len(sys.argv) > 1 else None
    inc = get_incident(cid)
    print(json.dumps({k: inc.get(k) for k in ("source", "capture", "verdict")}, indent=2, default=str))
    print("\n".join("- " + n for n in inc.get("narrative", [])))
