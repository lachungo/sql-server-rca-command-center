"""
Monitored instances - SQL-IT-Tech RCA Command Center (v0.4)

Instances are stored in RCACommandCenter.cc.Instance and managed from the
Instances page (add, test, enable/disable collection and alerts, remove).
SQL-authentication passwords are encrypted with Windows DPAPI for the current
Windows user; they are never stored in plain text and never returned to the
browser or to MCP clients.
"""
from __future__ import annotations

import os
import threading
import time

import db

_lock = threading.Lock()
_cache: dict = {"t": 0.0, "rows": []}
CACHE_SEC = 10


def _demo() -> bool:
    return os.getenv("LIVE_SOURCE", "sql").strip().lower() == "demo" or not db.repo_configured()


# ---------------------------------------------------------------- DPAPI
def _protect(secret: str | None) -> bytes | None:
    if not secret:
        return None
    try:
        import win32crypt
    except ImportError as exc:
        raise RuntimeError("Storing SQL-authentication passwords needs pywin32 (Windows DPAPI).") from exc
    return win32crypt.CryptProtectData(secret.encode("utf-8"), "RCA Command Center", None, None, None, 0)


def _unprotect(blob) -> str | None:
    if not blob:
        return None
    import win32crypt
    return win32crypt.CryptUnprotectData(bytes(blob), None, None, None, 0)[1].decode("utf-8")


# ---------------------------------------------------------------- storage
def _repo():
    return db.get_connection("repo")


def _rows() -> list[dict]:
    conn = _repo()
    try:
        cur = conn.cursor()
        cur.execute("""SELECT InstanceID, DisplayName, ServerName, AuthMode, UserName, PasswordBlob, Environment,
                              IsEnabled, CollectEnabled, AlertEnabled, IsDefault, AddedUTC
                       FROM cc.Instance WHERE IsDeleted = 0 ORDER BY IsDefault DESC, DisplayName;""")
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        conn.close()


def _shape(r: dict, with_secret: bool) -> dict:
    d = {"id": r["InstanceID"], "name": r["DisplayName"], "server": r["ServerName"], "auth": r["AuthMode"],
         "user": r["UserName"], "environment": r["Environment"], "enabled": bool(r["IsEnabled"]),
         "collect": bool(r["CollectEnabled"]), "alerts": bool(r["AlertEnabled"]), "is_default": bool(r["IsDefault"]),
         "has_password": r["PasswordBlob"] is not None,
         "added_utc": r["AddedUTC"].isoformat(sep=" ", timespec="seconds") if r.get("AddedUTC") else None}
    if with_secret:
        d["password"] = _unprotect(r["PasswordBlob"]) if r["PasswordBlob"] is not None else None
    return d


def ensure_default():
    """First start: register the instance from .env so nothing changes for existing setups."""
    if _demo():
        return
    conn = _repo()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM cc.Instance WHERE IsDeleted = 0;")
        if cur.fetchone()[0]:
            return
        server = os.getenv("SQL_SERVER")
        if not server:
            return
        auth = os.getenv("SQL_AUTH", "windows").lower()
        blob = _protect(os.getenv("SQL_PASSWORD")) if auth == "sql" else None
        cur.execute("""INSERT cc.Instance (DisplayName, ServerName, AuthMode, UserName, PasswordBlob, Environment,
                                           IsEnabled, CollectEnabled, AlertEnabled, IsDefault)
                       VALUES (?, ?, ?, ?, ?, ?, 1, 1, 1, 1);""",
                    server, server, auth, os.getenv("SQL_USER") if auth == "sql" else None, blob, "Lab")
        # v0.3 data was collected before instances existed: attach it to this first instance
        cur.execute("SELECT MAX(InstanceID) FROM cc.Instance;")
        first = cur.fetchone()[0]
        cur.execute("UPDATE cc.Snapshot SET InstanceID = ? WHERE InstanceID IS NULL;", first)
        cur.execute("UPDATE cc.Deadlock SET InstanceID = ? WHERE InstanceID IS NULL;", first)
    finally:
        conn.close()
    invalidate()


def invalidate():
    _cache["t"] = 0.0


def list_all(with_secret: bool = False) -> list[dict]:
    if _demo():
        nm = "DEMO-SQL01" if os.getenv("LIVE_SOURCE", "sql").strip().lower() == "demo" else os.getenv("SQL_SERVER", "?")
        return [{"id": 0, "name": nm, "server": nm, "auth": "env", "user": None,
                 "environment": "Demo", "enabled": True, "collect": False, "alerts": False, "is_default": True,
                 "has_password": False, "added_utc": None, "demo": True}]
    with _lock:
        if time.time() - _cache["t"] > CACHE_SEC:
            ensure_default()
            _cache["rows"] = _rows()
            _cache["t"] = time.time()
        rows = list(_cache["rows"])
    return [_shape(r, with_secret) for r in rows]


def resolve(ref=None) -> dict | None:
    """Instance by id or display/server name; default instance when ref is empty. Includes the secret."""
    if _demo():
        return None   # demo data, or the single instance from .env (db.get_connection("live"))
    items = list_all(with_secret=True)
    if not items:
        return None
    if ref in (None, "", "0", 0) and not _demo():
        return next((i for i in items if i["is_default"] and i["enabled"]), next((i for i in items if i["enabled"]), items[0]))
    s = str(ref).strip().lower()
    for i in items:
        if str(i["id"]) == s or i["name"].lower() == s or i["server"].lower() == s:
            return i
    raise ValueError(f"Unknown instance: {ref}")


def public(inst: dict | None) -> dict | None:
    if inst is None:
        return None
    return {k: v for k, v in inst.items() if k != "password"}


# ---------------------------------------------------------------- management (UI only)
def test(spec: dict) -> dict:
    """Connect with the given settings and check what the console needs. Changes nothing."""
    inst = {"server": spec["server"].strip(), "auth": spec.get("auth", "windows"),
            "user": spec.get("user") or None, "password": spec.get("password") or None}
    if spec.get("id") and not inst["password"] and inst["auth"] == "sql":
        inst["password"] = resolve(spec["id"]).get("password")
    t = time.time()
    conn = db.connect_instance(inst)
    try:
        cur = conn.cursor()
        cur.execute("""SELECT @@SERVERNAME AS server_name,
                              CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(50)) AS version,
                              CAST(SERVERPROPERTY('Edition') AS nvarchar(100)) AS edition,
                              HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE') AS view_server_state,
                              (SELECT COUNT(*) FROM sys.databases WHERE is_query_store_on = 1) AS query_store_dbs,
                              (SELECT host_platform FROM sys.dm_os_host_info) AS platform;""")
        r = dict(zip([c[0] for c in cur.description], cur.fetchone()))
    finally:
        conn.close()
    r["ok"] = bool(r["view_server_state"])
    r["latency_ms"] = round((time.time() - t) * 1000)
    r["message"] = ("Connected. VIEW SERVER STATE is granted." if r["ok"] else
                    "Connected, but VIEW SERVER STATE is missing: the live pages need it.")
    return r


def add(spec: dict) -> dict:
    if _demo():
        raise RuntimeError("Instances can be added once the RCACommandCenter repository is configured.")
    name = (spec.get("name") or spec["server"]).strip()
    server = spec["server"].strip()
    auth = spec.get("auth", "windows").lower()
    if auth not in ("windows", "sql"):
        raise ValueError("auth must be windows or sql")
    if auth == "sql" and not (spec.get("user") and spec.get("password")):
        raise ValueError("SQL authentication needs a user and a password.")
    blob = _protect(spec.get("password")) if auth == "sql" else None
    conn = _repo()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM cc.Instance WHERE IsDeleted = 0 AND (DisplayName = ? OR ServerName = ?);",
                    name, server)
        if cur.fetchone()[0]:
            raise ValueError(f"{name} / {server} is already registered.")
        cur.execute("""INSERT cc.Instance (DisplayName, ServerName, AuthMode, UserName, PasswordBlob, Environment,
                                           IsEnabled, CollectEnabled, AlertEnabled, IsDefault)
                       OUTPUT inserted.InstanceID
                       VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 0);""",
                    name, server, auth, spec.get("user") if auth == "sql" else None, blob,
                    spec.get("environment") or "Lab", 1 if spec.get("collect", True) else 0,
                    1 if spec.get("alerts", True) else 0)
        new_id = cur.fetchone()[0]
    finally:
        conn.close()
    invalidate()
    return {"ok": True, "id": new_id}


def update(inst_id: int, changes: dict) -> dict:
    allowed = {"enabled": "IsEnabled", "collect": "CollectEnabled", "alerts": "AlertEnabled"}
    sets, vals = [], []
    for k, col in allowed.items():
        if k in changes:
            sets.append(f"{col} = ?")
            vals.append(1 if changes[k] else 0)
    if "environment" in changes:
        sets.append("Environment = ?")
        vals.append(str(changes["environment"])[:20])
    conn = _repo()
    try:
        cur = conn.cursor()
        if changes.get("is_default"):
            cur.execute("UPDATE cc.Instance SET IsDefault = 0;")
            sets.append("IsDefault = 1")
        if sets:
            cur.execute(f"UPDATE cc.Instance SET {', '.join(sets)} WHERE InstanceID = ? AND IsDeleted = 0;",
                        *vals, int(inst_id))
    finally:
        conn.close()
    invalidate()
    return {"ok": True}


def remove(inst_id: int) -> dict:
    """Removes the instance from monitoring. Its collected history is kept (and purged by retention)."""
    conn = _repo()
    try:
        cur = conn.cursor()
        cur.execute("""UPDATE cc.Instance SET IsDeleted = 1, IsEnabled = 0, IsDefault = 0, PasswordBlob = NULL
                       WHERE InstanceID = ?;""", int(inst_id))
        cur.execute("""IF NOT EXISTS (SELECT 1 FROM cc.Instance WHERE IsDeleted = 0 AND IsDefault = 1)
                       UPDATE TOP (1) cc.Instance SET IsDefault = 1 WHERE IsDeleted = 0 AND IsEnabled = 1;""")
    finally:
        conn.close()
    invalidate()
    return {"ok": True}
