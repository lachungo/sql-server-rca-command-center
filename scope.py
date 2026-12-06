"""
SQL-IT-Tech RCA Command Center - database scope (v0.8)

Everything in the console can be scoped to an INSTANCE (header) and, where SQL Server keeps the
evidence per database, to one DATABASE. Applications are not a scope: one application often spans
several databases and one database often serves several applications.

What can be split by database:  sessions, blocking chains, long-running queries, Query Store,
                                 data/log file I/O, log fullness, top CPU statements.
What cannot (instance-wide):     wait statistics, CPU, memory, tempdb, worker threads.
Those are shown with an "instance-wide" label instead of being silently filtered.
"""
from __future__ import annotations

import json
import re
import threading
import time

import live_health

INSTANCE_WIDE_NOTE = ("SQL Server reports this for the whole instance, not per database: every database on "
                      "the instance shares it.")

_cache: dict = {}
_lock = threading.Lock()
DEMO_DBS = ["BlockingLab", "DemoDB", "SQL-IT-Dimensions", "ReportsDW"]


def list_databases(inst=None) -> list[str]:
    if live_health.live_source() == "demo":
        return list(DEMO_DBS)
    k = live_health._key(inst)
    with _lock:
        hit = _cache.get(k)
        if hit and time.time() - hit[0] < 60:
            return list(hit[1])
    rows = live_health._query("SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 ORDER BY name;",
                              inst=inst)
    names = [r["name"] for r in rows]
    with _lock:
        _cache[k] = (time.time(), names)
    return names


def norm(name: str | None) -> str | None:
    return (name or "").strip() or None


def same(a, b) -> bool:
    return bool(a) and bool(b) and str(a).lower() == str(b).lower()


def _squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def detect(text: str, inst=None) -> str | None:
    """A database named in a question: exact, case-insensitive, or with spaces/dashes/underscores ignored."""
    try:
        names = list_databases(inst)
    except Exception:
        return None
    t = text.lower()
    for n in sorted(names, key=len, reverse=True):
        if re.search(r"(?<![a-z0-9_])" + re.escape(n.lower()) + r"(?![a-z0-9_])", t):
            return n
    # Same name written with spaces, dashes or underscores ("sql it dimensions"): the whole phrase must
    # match, never a database whose name is only part of a longer word (that would pick a different one).
    words = re.findall(r"[A-Za-z0-9]+", text)
    by_sq = {_squash(n): n for n in names if len(_squash(n)) >= 4}
    for size in range(min(5, len(words)), 0, -1):
        for i in range(len(words) - size + 1):
            hit = by_sq.get(_squash("".join(words[i:i + size])))
            if hit:
                return hit
    return None


STOP = {"why", "what", "who", "when", "where", "which", "how", "is", "are", "was", "the", "slow", "log", "logs",
        "right", "now", "today", "yesterday", "blocking", "blocked", "database", "databases", "instance", "server",
        "sql", "query", "queries", "tempdb", "memory", "cpu", "disk", "app", "application", "show", "plan", "plans",
        "session", "sessions", "waits", "deadlocks", "deadlock", "incident", "incidents", "kill", "force", "help"}


def unknown_name(text: str, inst=None) -> dict | None:
    """A word that looks like a database name (dashes, underscores, CamelCase, or said to be a database)
    but is not a database on this instance. Returns it with the closest real names, else None."""
    import difflib
    try:
        names = list_databases(inst)
    except Exception:
        return None
    cands = []
    for m in re.finditer(r"(?:\b(?:database|db)\s+)?([A-Za-z][\w\-\.]{3,})", text):
        tok = m.group(1).strip(".-")
        said_db = bool(re.match(r"(?:database|db)\s", m.group(0), re.I))
        looks = ("-" in tok or "_" in tok or len(re.findall(r"[A-Z]", tok)) >= 2) and \
                not re.match(r"(?i)(usp_|sp_|xp_|dbo\.|lck_|pageiolatch|cxpacket|writelog|sos_|async_|resource_)", tok)
        if (said_db or looks) and tok.lower() not in STOP and not any(same(tok, n) for n in names):
            cands.append(tok)
    for tok in cands:
        close = difflib.get_close_matches(tok.lower(), [n.lower() for n in names], n=3, cutoff=0.5)
        close = [next(n for n in names if n.lower() == c) for c in close]
        return {"name": tok, "closest": close, "all": names}
    return None


# ------------------------------------------------------------------ live chains
def _walk(node):
    yield node
    for c in node.get("blocking", []) or []:
        yield from _walk(c)


def chain_databases(chain: dict) -> set[str]:
    return {n.get("database") for n in _walk(chain["head_blocker"]) if n.get("database")}


def filter_snapshot(snap: dict, db: str | None) -> dict:
    if not db:
        return snap
    keep = [c for c in snap.get("chains", []) if any(same(d, db) for d in chain_databases(c))]
    out = dict(snap)
    out["chains"] = keep
    out["chain_count"] = len(keep)
    out["sessions_blocked_total"] = sum(c["sessions_blocked_total"] for c in keep)
    out["blocking_detected"] = bool(keep)
    out["database_scope"] = db
    out["scope_note"] = (f"Chains that touch {db}. A head blocker in another database is kept when it blocks "
                         f"a session in {db}.")
    return out


def filter_long(d: dict, db: str | None) -> dict:
    if not db:
        return d
    out = dict(d)
    out["queries"] = [q for q in d.get("queries", []) if same(q.get("database_name"), db)]
    out["database_scope"] = db
    return out


# ------------------------------------------------------------------ stored incident evidence
def stored_chain_databases(c: dict) -> set[str]:
    dbs = {c.get("HeadDatabase")} - {None}
    try:
        tree = json.loads(c.get("ChainJson") or "null")
        if tree:
            dbs |= {n.get("database") for n in _walk(tree.get("head_blocker", tree)) if n.get("database")}
    except (ValueError, TypeError, AttributeError):
        pass
    return dbs


def database_impact(d: dict, db: str, verdict: dict | None) -> dict:
    """How one database was involved in an instance-wide incident window."""
    chains = [c for c in d.get("chains", []) if any(same(x, db) for x in stored_chain_databases(c))]
    heads = {c["HeadSessionID"] for c in chains}
    heads_in_db = {c["HeadSessionID"] for c in chains if same(c.get("HeadDatabase"), db)}
    longs = [q for q in d.get("longs", []) if same(q.get("DatabaseName"), db)]
    long_sessions = {q["SessionID"] for q in longs}
    blocked_long = {q["SessionID"] for q in longs if q.get("BlockingSessionID")}
    involved = bool(chains or longs)
    lines = []
    if chains:
        lines.append(f"{len(heads)} head blocker(s) affected {db}"
                     + (f"; {len(heads_in_db)} of them were working in {db} itself" if heads_in_db else
                        "; all of them were working in OTHER databases on this instance"))
        worst = max(chains, key=lambda c: c.get("MaxWaitSec") or 0)
        lines.append(f"Worst chain: head session {worst['HeadSessionID']} ({worst.get('HeadProgram') or '-'}, "
                     f"database {worst.get('HeadDatabase') or '-'}), up to {worst.get('SessionsBlocked')} session(s) "
                     f"blocked, longest wait {int(worst.get('MaxWaitSec') or 0)} s")
    if longs:
        objs = sorted({q.get("ObjectName") or "ad hoc SQL" for q in longs})
        lines.append(f"{len(long_sessions)} long-running request(s) in {db}"
                     + (f", {len(blocked_long)} of them only waiting on a blocker" if blocked_long else "")
                     + f": {', '.join(objs[:4])}")
    if not involved:
        lines.append(f"No blocking chain and no long-running request in {db} was recorded in this window. "
                     f"If users of {db} saw slowness, it came from instance-wide pressure (below) or from outside "
                     "SQL Server.")
    if verdict and verdict.get("domain") not in (None, "INCONCLUSIVE"):
        lines.append(f"Instance-wide root cause for the same window: {verdict.get('display')} "
                     f"({verdict.get('role')}). Waits, CPU and memory are shared by every database.")
    return {"database": db, "involved": involved, "chains": len(chains), "head_blockers": sorted(heads),
            "head_blockers_in_database": sorted(heads_in_db), "long_running_sessions": sorted(long_sessions),
            "lines": lines, "note": INSTANCE_WIDE_NOTE}
