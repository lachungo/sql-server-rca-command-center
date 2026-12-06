"""
Alerting - SQL-IT-Tech RCA Command Center (v0.3)

Watches the live instance and, when a problem crosses a threshold, emails a
detailed diagnosis (what, who, evidence, where to start) with the evidence
attached (.sqlplan / .xdl). It diagnoses; it never fixes, kills or changes
anything.

Delivery methods (ALERT_METHOD):
  outlook -> classic Outlook desktop via COM (pywin32); uses your signed-in
             profile, no password stored. Not supported by the "new Outlook".
  smtp    -> any SMTP server, e.g. Microsoft 365: smtp.office365.com:587 STARTTLS
  file    -> writes the email to .\\alerts\\outbox (testing / demos)

Run inside the dashboard (ALERT_ENABLED=true) or standalone:
  python alerts.py --test      send one test email
  python alerts.py --once      run all checks once
  python alerts.py             keep monitoring
"""
from __future__ import annotations

import argparse
import html
import json
import os
import smtplib
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import blockwatch
import live_health

BASE_DIR = Path(__file__).resolve().parent
ALERT_DIR = BASE_DIR / "alerts"
LOG_PATH = ALERT_DIR / "alert_log.jsonl"
LAST_HTML = ALERT_DIR / "last_alert.html"


def _env(name, default=None):
    v = os.getenv(name)
    return v if v not in (None, "") else default


def cfg() -> dict:
    return {
        "enabled": str(_env("ALERT_ENABLED", "false")).lower() in ("1", "true", "yes"),
        "method": _env("ALERT_METHOD", "outlook").lower(),
        "to": _env("ALERT_TO", ""),
        "from": _env("ALERT_FROM", ""),
        "outlook_account": _env("ALERT_OUTLOOK_ACCOUNT", ""),
        "smtp_host": _env("SMTP_HOST", "smtp.office365.com"),
        "smtp_port": int(_env("SMTP_PORT", "587")),
        "smtp_user": _env("SMTP_USER", ""),
        "smtp_password": _env("SMTP_PASSWORD", ""),
        "interval": int(_env("ALERT_INTERVAL_SEC", "60")),
        "cooldown_min": int(_env("ALERT_COOLDOWN_MIN", "30")),
        "blocking_wait_sec": int(_env("ALERT_BLOCKING_WAIT_SEC", "60")),
        "long_running_sec": int(_env("ALERT_LONG_RUNNING_SEC", "300")),
        "deadlocks": str(_env("ALERT_DEADLOCKS", "true")).lower() in ("1", "true", "yes"),
    }


# =========================================================================
# Delivery
# =========================================================================
def send(subject: str, body_html: str, attachments: list[tuple[str, str]] | None = None) -> str:
    c = cfg()
    attachments = attachments or []
    if not c["to"]:
        raise RuntimeError("ALERT_TO is not set in .env")
    ALERT_DIR.mkdir(exist_ok=True)
    LAST_HTML.write_text(body_html, encoding="utf-8")

    if c["method"] == "file":
        out = ALERT_DIR / "outbox"
        out.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        (out / f"{stamp}.html").write_text(f"<!-- To: {c['to']} | Subject: {subject} -->\n{body_html}", encoding="utf-8")
        for name, content in attachments:
            (out / f"{stamp}_{name}").write_text(content, encoding="utf-8")
        return f"written to {out}"

    if c["method"] == "outlook":
        import pythoncom  # pywin32
        import win32com.client
        pythoncom.CoInitialize()
        try:
            ol = win32com.client.Dispatch("Outlook.Application")
            mail = ol.CreateItem(0)
            mail.To = c["to"]
            mail.Subject = subject
            mail.HTMLBody = body_html
            if c["outlook_account"]:
                for acct in ol.Session.Accounts:
                    if str(acct.SmtpAddress).lower() == c["outlook_account"].lower():
                        mail.SendUsingAccount = acct
                        break
                else:
                    mail.SentOnBehalfOfName = c["outlook_account"]
            tmp = ALERT_DIR / "attach"
            tmp.mkdir(exist_ok=True)
            for name, content in attachments:
                p = tmp / name
                p.write_text(content, encoding="utf-8")
                mail.Attachments.Add(str(p))
            mail.Send()
            return "sent via Outlook"
        finally:
            pythoncom.CoUninitialize()

    if c["method"] == "smtp":
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = c["from"] or c["smtp_user"]
        msg["To"] = c["to"]
        msg.set_content("This alert needs an HTML-capable mail client.")
        msg.add_alternative(body_html, subtype="html")
        for name, content in attachments:
            msg.add_attachment(content.encode("utf-8"), maintype="application", subtype="xml", filename=name)
        with smtplib.SMTP(c["smtp_host"], c["smtp_port"], timeout=30) as s:
            s.starttls(context=ssl.create_default_context())
            if c["smtp_user"]:
                s.login(c["smtp_user"], c["smtp_password"])
            s.send_message(msg)
        return f"sent via SMTP {c['smtp_host']}"

    raise RuntimeError(f"Unknown ALERT_METHOD: {c['method']}")


# =========================================================================
# Email bodies (inline styles: Outlook ignores most <style> rules)
# =========================================================================
E = html.escape
SEV_COLOR = {"HIGH": "#c81e3a", "MEDIUM": "#b45309", "LOW": "#15803d", "INFO": "#475569"}


def _wrap(title: str, severity: str, server: str, intro: str, sections: list[tuple[str, str]]) -> str:
    color = SEV_COLOR.get(severity, "#475569")
    body = "".join(
        f'<tr><td style="padding:14px 22px 4px;font:600 12px Segoe UI,Arial;color:#475569;text-transform:uppercase;'
        f'letter-spacing:.6px">{E(h)}</td></tr><tr><td style="padding:0 22px 6px;font:14px/1.5 Segoe UI,Arial;'
        f'color:#0f172a">{c}</td></tr>' for h, c in sections)
    return f"""<html><body style="margin:0;background:#eef2f7">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f7;padding:18px 0"><tr><td align="center">
<table width="760" cellpadding="0" cellspacing="0" style="background:#ffffff;border:1px solid #d6dde8;border-radius:8px">
<tr><td style="background:#0b1220;padding:16px 22px;border-radius:8px 8px 0 0">
 <div style="font:700 18px Segoe UI,Arial;color:#ffffff">{E(title)}</div>
 <div style="font:12px Segoe UI,Arial;color:#8da2c0;margin-top:3px">SQL-IT-Tech Solutions · RCA Command Center alert · server {E(server)} ·
 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC</div></td></tr>
<tr><td style="padding:16px 22px 4px"><span style="background:{color};color:#fff;font:700 11px Segoe UI,Arial;padding:4px 9px;
 border-radius:10px">{E(severity)}</span>
 <div style="font:15px/1.5 Segoe UI,Arial;color:#0f172a;margin-top:10px">{intro}</div></td></tr>
{body}
<tr><td style="padding:16px 22px 20px"><div style="background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font:12.5px/1.5 Segoe UI,Arial;
 padding:10px 12px;border-radius:6px">Diagnosis only. The RCA Command Center did not kill sessions, force plans, create indexes or
 change any setting. Any corrective action needs a human decision.</div>
 <div style="font:11px Segoe UI,Arial;color:#64748b;margin-top:10px">Open the console: http://127.0.0.1:{os.getenv('DASHBOARD_PORT', '8765')}/</div>
</td></tr></table></td></tr></table></body></html>"""


def _ul(items) -> str:
    return "<ul style='margin:4px 0 0 18px;padding:0'>" + "".join(f"<li style='margin:3px 0'>{E(str(i))}</li>" for i in items) + "</ul>"


def _ol(items) -> str:
    return "<ol style='margin:4px 0 0 18px;padding:0'>" + "".join(f"<li style='margin:3px 0'>{E(str(i))}</li>" for i in items) + "</ol>"


def _pre(text) -> str:
    return (f"<pre style='white-space:pre-wrap;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:9px;"
            f"font:12px Consolas,monospace;color:#0f172a;margin:4px 0'>{E(text or '-')}</pre>")


def _kv(rows) -> str:
    return ("<table cellpadding='0' cellspacing='0' style='border-collapse:collapse;font:13px Segoe UI,Arial'>" +
            "".join(f"<tr><td style='padding:3px 14px 3px 0;color:#64748b'>{E(k)}</td><td style='padding:3px 0'>{E(str(v))}</td></tr>"
                    for k, v in rows) + "</table>")


def blocking_email(chain: dict, server: str) -> tuple[str, str]:
    h, d = chain["head_blocker"], chain["diagnosis"]
    fmt = blockwatch._fmt

    def flat(n):
        out = []
        for c in n.get("blocking", []):
            out.append(c)
            out.extend(flat(c))
        return out

    victims = flat(h)
    vt = "".join(f"<tr><td style='padding:3px 10px 3px 0'>{'&nbsp;' * 4 * (v['chain_level'] - 1)}└ {v['session_id']}</td>"
                 f"<td style='padding:3px 10px'>{E(v['wait_type'] or '')}</td><td style='padding:3px 10px'>{fmt(v['wait_sec'])}</td>"
                 f"<td style='padding:3px 10px'>{E(v['waiting_on_object'] or v['wait_resource'] or '')}</td>"
                 f"<td style='padding:3px 10px'>{E(v['program'] or '')}</td></tr>" for v in victims)
    subject = (f"[{chain['severity']}] Blocking on {server}: session {h['session_id']} is blocking "
               f"{chain['sessions_blocked_total']} session(s), longest wait {fmt(chain['max_wait_sec'])}")
    body = _wrap("Blocking detected", chain["severity"], server,
                 f"Session <b>{h['session_id']}</b> ({E(h['login'] or '')} on {E(h['host'] or '')}, {E(h['program'] or '')}) "
                 f"is the head blocker. {chain['sessions_blocked_total']} session(s) are waiting; the longest has waited "
                 f"<b>{fmt(chain['max_wait_sec'])}</b>.",
                 [("Diagnosis", _ul(d["findings"])),
                  ("Head blocker", _kv([("Session", h["session_id"]), ("Status", h["session_status"]),
                                        ("Database", h["database"]), ("Transaction open for", fmt(h["transaction_age_sec"])),
                                        ("Idle for", fmt(h["idle_sec"])), ("Locks held", h.get("locks_held"))])
                   + _pre(h.get("current_statement") or h.get("last_batch_text"))),
                  ("Blocked sessions", f"<table style='border-collapse:collapse;font:12.5px Segoe UI,Arial'>{vt}</table>"),
                  ("What to do", _ol(d["suggested_actions"]))])
    return subject, body


def deadlock_email(dl: dict, server: str) -> tuple[str, str]:
    procs = "".join(
        f"<div style='margin:8px 0'><b>Session {E(str(p['spid']))}{' (VICTIM)' if p['victim'] else ''}</b> · "
        f"{E(p['login'] or '')} · {E(p['host'] or '')} · {E(p['app'] or '')} · isolation {E(p['isolation'] or '')}"
        f"{' · ' + E(p['procedure']) if p.get('procedure') else ''}{_pre(p['statement'] or p['input_buffer'])}</div>"
        for p in dl["processes"])
    victim = next((p for p in dl["processes"] if p["victim"]), {})
    subject = f"[HIGH] Deadlock on {server}: session {victim.get('spid', '?')} was chosen as victim"
    body = _wrap("Deadlock detected", "HIGH", server, E(dl["summary"]),
                 [("How it happened", _ul(dl["story"])), ("Sessions involved", procs),
                  ("What to do", _ol(dl["advice"])),
                  ("Evidence", "The deadlock graph is attached (.xdl). Open it in SSMS to see the picture.")])
    return subject, body


def long_running_email(q: dict, plan: dict | None, server: str, threshold: int) -> tuple[str, str]:
    a = (plan or {}).get("analysis") or {}
    fnd = a.get("findings", [])
    sev = "HIGH" if any(f["severity"] == "HIGH" for f in fnd) or q["elapsed_sec"] >= threshold * 3 else "MEDIUM"
    subject = (f"[{sev}] Long-running query on {server}: session {q['session_id']} running "
               f"{blockwatch._fmt(q['elapsed_sec'])} in {q.get('database_name')}")
    findings_html = "".join(
        f"<div style='margin:6px 0'><b style='color:{SEV_COLOR.get(f['severity'], '#475569')}'>{E(f['severity'])}</b> · "
        f"<b>{E(f['type'])}</b>: {E(f['text'])}<br><span style='color:#15803d'>Start here: {E(f['start_here'])}</span></div>"
        for f in fnd[:8]) or "No plan warnings were found."
    params = a.get("parameters") or []
    ptab = ("<table style='border-collapse:collapse;font:12.5px Segoe UI,Arial'><tr><th align=left>Parameter</th>"
            "<th align=left style='padding-left:12px'>Compiled</th><th align=left style='padding-left:12px'>Runtime</th></tr>" +
            "".join(f"<tr style='{'background:#fef3c7' if p['differs'] else ''}'><td>{E(p['name'] or '')}</td>"
                    f"<td style='padding-left:12px'>{E(str(p['compiled']))}</td><td style='padding-left:12px'>{E(str(p['runtime']))}</td></tr>"
                    for p in params) + "</table>") if params else "No parameter list in this plan."
    body = _wrap("Long-running query", sev, server,
                 f"Session <b>{q['session_id']}</b> ({E(q.get('login_name') or '')}, {E(q.get('program_name') or '')}) has been "
                 f"running for <b>{blockwatch._fmt(q['elapsed_sec'])}</b> (threshold {blockwatch._fmt(threshold)}).",
                 [("Right now", _kv([("Status", q.get("status")), ("Wait", q.get("wait_type") or "none"),
                                     ("Blocked by", q.get("blocking_session_id") or "-"), ("CPU", f"{(q.get('cpu_ms') or 0)/1000:,.1f} s"),
                                     ("Logical reads", f"{q.get('logical_reads') or 0:,}"), ("Object", q.get("object_name") or "ad hoc")])
                   + _ul(q.get("hints") or [])),
                  ("Statement", _pre(q.get("statement_text"))),
                  ("Plan in plain English", E(a.get("plain_english") or "No plan available.")),
                  ("Plan findings", findings_html),
                  ("Compiled vs runtime parameters", ptab),
                  ("Evidence", "The execution plan is attached (.sqlplan). Open it in SSMS.")])
    return subject, body


# =========================================================================
# Monitor
# =========================================================================
class Monitor:
    def __init__(self):
        self.state: dict[str, float] = {}
        self.baselined_ids: set = set()
        self.thread: threading.Thread | None = None
        self.stop_flag = threading.Event()
        self.last_run: str | None = None
        self.last_error: str | None = None

    def _due(self, key: str) -> bool:
        cd = cfg()["cooldown_min"] * 60
        t = self.state.get(key)
        return t is None or time.time() - t >= cd

    def _log(self, kind, subject, result, ok=True, inst_id=None):
        ALERT_DIR.mkdir(exist_ok=True)
        rec = {"utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "kind": kind,
               "subject": subject, "result": result, "ok": ok}
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        try:
            import repository
            body = LAST_HTML.read_text(encoding="utf-8") if LAST_HTML.exists() else None
            repository.log_alert(kind, subject, result, ok, body, inst_id)
        except Exception:
            pass

    def _emit(self, key, kind, subject, body, attachments=None, inst_id=None):
        try:
            res = send(subject, body, attachments)
            self.state[key] = time.time()
            self._log(kind, subject, res, True, inst_id)
        except Exception as exc:
            self._log(kind, subject, f"{type(exc).__name__}: {exc}", False, inst_id)
            raise

    def run_once(self) -> list[str]:
        import instances
        fired = []
        for inst in instances.list_all(with_secret=True):
            if not (inst["enabled"] and inst["alerts"]):
                continue
            try:
                fired += self._check(None if inst.get("demo") else inst)
            except Exception as exc:
                self.last_error = f"{inst['name']}: {type(exc).__name__}: {exc}"
        self.last_run = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return fired

    def _check(self, inst: dict | None) -> list[str]:
        c = cfg()
        iid = inst["id"] if inst else 0
        fired = []
        snap = blockwatch.get_snapshot(inst)
        server = snap.get("server_name", inst["server"] if inst else "?")

        for ch in snap.get("chains", []):
            if (ch["max_wait_sec"] or 0) >= c["blocking_wait_sec"]:
                h = ch["head_blocker"]
                key = f"{iid}:blk:{h['session_id']}:{h.get('transaction_started')}"
                if self._due(key):
                    s, b = blocking_email(ch, server)
                    self._emit(key, "blocking", s, b, None, iid)
                    fired.append(s)

        if c["deadlocks"]:
            dls = live_health.get_deadlocks(24, 20, inst)
            if iid not in self.baselined_ids:      # never email old history on first start
                for d in dls["deadlocks"]:
                    self.state[f"{iid}:dl:{d['timestamp_utc']}"] = time.time()
                self.baselined_ids.add(iid)
            else:
                for d in dls["deadlocks"]:
                    key = f"{iid}:dl:{d['timestamp_utc']}"
                    if d.get("ok") and key not in self.state:
                        s, b = deadlock_email(d, server)
                        xml = live_health.get_deadlock_xml(d["index"], 24, 20, inst) or ""
                        self._emit(key, "deadlock", s, b, [(f"deadlock_{d['index']}.xdl", xml)], iid)
                        fired.append(s)

        lq = live_health.get_long_running(c["long_running_sec"], inst)
        for q in lq["queries"]:
            key = f"{iid}:long:{q['session_id']}:{q.get('start_time')}"
            if self._due(key) and not q.get("blocking_session_id"):   # victims are covered by the blocking alert
                plan = None
                try:
                    plan = live_health.get_live_plan(q["session_id"], inst)
                except Exception:
                    pass
                s, b = long_running_email(q, plan, server, c["long_running_sec"])
                att = [(f"session_{q['session_id']}.sqlplan", plan["plan_xml"])] if plan and plan.get("plan_xml") else []
                self._emit(key, "long_running", s, b, att, iid)
                fired.append(s)
        return fired

    def _loop(self):
        while not self.stop_flag.is_set():
            try:
                self.run_once()
                self.last_error = None
            except Exception as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
            self.stop_flag.wait(cfg()["interval"])

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self._loop, name="rcacc-alerts", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_flag.set()


MONITOR = Monitor()


def status() -> dict:
    c = cfg()
    safe = {k: v for k, v in c.items() if k not in ("smtp_password",)}
    return {"config": safe, "running": bool(MONITOR.thread and MONITOR.thread.is_alive()),
            "last_run_utc": MONITOR.last_run, "last_error": MONITOR.last_error, "recent": recent(15)}


def recent(n: int = 20) -> list[dict]:
    if not LOG_PATH.exists():
        return []
    lines = LOG_PATH.read_text(encoding="utf-8").strip().splitlines()
    return [json.loads(x) for x in lines[-n:]][::-1]


def send_test(inst: dict | None = None) -> dict:
    """A realistic sample alert built from the current blocking snapshot (or demo data)."""
    if inst is None:
        import instances
        inst = instances.resolve(None)
    snap = blockwatch.get_snapshot(inst if inst and not inst.get("demo") else None)
    if snap.get("chains"):
        s, b = blocking_email(snap["chains"][0], snap.get("server_name", "?"))
        s = "[TEST] " + s
    else:
        s = f"[TEST] RCA Command Center alert test from {snap.get('server_name', '?')}"
        b = _wrap("Alert test", "INFO", snap.get("server_name", "?"),
                  "Email delivery works. No blocking is present right now, so this test has no diagnosis.", [])
    res = send(s, b)
    MONITOR._log("test", s, res)
    return {"ok": True, "subject": s, "result": res}


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    if a.test:
        print(json.dumps(send_test(), indent=2))
    elif a.once:
        print("\n".join(MONITOR.run_once()) or "Nothing crossed a threshold.")
    else:
        print(f"Monitoring every {cfg()['interval']}s. Ctrl+C to stop.")
        MONITOR._loop()
