"""
Shared SQL Server connection helper - SQL-IT-Tech RCA Command Center (v0.3)

Connection profiles (all settings in .env next to this file):
  live -> instance being monitored                 SQL_*       (read-only use)
  repo -> RCACommandCenter repository database      REPO_SQL_*  (collector writes here)
  rca  -> legacy RCA Toolkit v1 repository (dbamaint) RCA_SQL_* (read-only history)

Every connection: autocommit on, short timeout, tagged APP name so the
monitor never reports its own sessions.
"""
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # demo / test environments without python-dotenv
    def load_dotenv(*_a, **_k):
        return False

# Load .env from this file's folder, not the current directory.
# MCP clients start the server from a different working directory.
load_dotenv(Path(__file__).resolve().parent / ".env")

APP_NAME_DEFAULT = "SQL-IT-Tech BlockWatch MCP"


def _odbc_escape(value: str) -> str:
    """Wrap a value in braces so characters like ; or } in passwords are safe."""
    return "{" + value.replace("}", "}}") + "}"


def app_name() -> str:
    return os.getenv("SQL_APP_NAME", APP_NAME_DEFAULT)


def _build(server, database, auth, user, password, driver, app) -> str:
    parts = [f"DRIVER={{{driver}}}", f"SERVER={server}", f"DATABASE={database}",
             "Encrypt=yes", "TrustServerCertificate=yes", f"APP={app}"]
    if (auth or "sql").lower() == "windows":
        parts.append("Trusted_Connection=yes")
    else:
        if not user or password is None:
            raise RuntimeError("SQL authentication needs a user and password in .env")
        parts.append(f"UID={user}")
        parts.append(f"PWD={_odbc_escape(password)}")
    return ";".join(parts) + ";"


PROFILES = {
    #        server env        database env          default db           auth env        user env        password env      app suffix
    "live": ("SQL_SERVER",      "SQL_DATABASE",      "master",            "SQL_AUTH",      "SQL_USER",      "SQL_PASSWORD",      ""),
    "repo": ("REPO_SQL_SERVER", "REPO_SQL_DATABASE", "RCACommandCenter",  "REPO_SQL_AUTH", "REPO_SQL_USER", "REPO_SQL_PASSWORD", " (repository)"),
    "rca":  ("RCA_SQL_SERVER",  "RCA_SQL_DATABASE",  "dbamaint",          "RCA_SQL_AUTH",  "RCA_SQL_USER",  "RCA_SQL_PASSWORD",  " (RCA reader)"),
}


def _dto(raw: bytes):
    """ODBC type -155 (datetimeoffset) -> timezone-aware datetime. pyodbc has no built-in reader for it."""
    from datetime import datetime, timedelta, timezone
    import struct
    y, mo, d, h, mi, s, ns, oh, om = struct.unpack("<6hI2h", raw)
    return datetime(y, mo, d, h, mi, s, ns // 1000, timezone(timedelta(hours=oh, minutes=om)))


def _ready(conn):
    conn.add_output_converter(-155, _dto)
    return conn


def get_connection(profile: str = "live"):
    import pyodbc  # imported here so demo mode works without the ODBC stack
    if profile not in PROFILES:
        raise ValueError(f"unknown connection profile: {profile}")
    s_env, d_env, d_def, a_env, u_env, p_env, suffix = PROFILES[profile]
    server = os.getenv(s_env) or (os.getenv("SQL_SERVER") if profile == "repo" else None)
    if not server:
        raise RuntimeError(f"{s_env} is not set in .env")
    auth_default = os.getenv("SQL_AUTH", "sql") if profile == "repo" and not os.getenv(s_env) else "windows"
    if profile == "live":
        auth_default = "sql"
    conn_str = _build(
        server=server,
        database=os.getenv(d_env, d_def),
        auth=os.getenv(a_env, auth_default),
        user=os.getenv(u_env) or (os.getenv("SQL_USER") if profile == "repo" else None),
        password=os.getenv(p_env) if os.getenv(p_env) is not None else
                 (os.getenv("SQL_PASSWORD") if profile == "repo" else None),
        driver=os.getenv("SQL_DRIVER", "ODBC Driver 18 for SQL Server"),
        app=app_name() + suffix,
    )
    return _ready(pyodbc.connect(conn_str, timeout=8, autocommit=True))


def connect_instance(inst: dict, database: str = "master"):
    """Connect to a monitored instance registered on the Instances page."""
    import pyodbc
    conn_str = _build(
        server=inst["server"], database=database, auth=inst.get("auth", "windows"),
        user=inst.get("user"), password=inst.get("password"),
        driver=os.getenv("SQL_DRIVER", "ODBC Driver 18 for SQL Server"), app=app_name(),
    )
    return _ready(pyodbc.connect(conn_str, timeout=8, autocommit=True))


def rca_configured() -> bool:
    return bool(os.getenv("RCA_SQL_SERVER"))


def repo_configured() -> bool:
    return bool(os.getenv("REPO_SQL_SERVER"))


def rca_source() -> str:
    """auto | sql | demo.  auto = sql when RCA_SQL_SERVER is set, else demo."""
    src = os.getenv("RCA_SOURCE", "auto").strip().lower()
    if src == "auto":
        return "sql" if rca_configured() else "demo"
    return src
