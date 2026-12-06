"""
SQL-IT-Tech RCA Command Center - web console (v0.5)

One "Incident RCA · Root Cause" console for junior DBAs, across any number of
registered SQL Server instances: overview, incident analysis, live blocking,
long-running queries + plans, wait statistics, Query Store, deadlocks,
RCA Toolkit v1 history, alerts, instance management, and plain-English questions.
Starts the collector and the alert monitor. Binds to 127.0.0.1 only.
"""
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Route

import alerts
import ask
import blockwatch
import domains
import instances
import scope
import sessions
import live_health
import rca
import repository

BASE_DIR = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = int(os.getenv("DASHBOARD_PORT", "8765"))


def _json(data, status=200):
    return Response(json.dumps(data, default=str), status_code=status, media_type="application/json")


def _err(exc, status=500):
    return JSONResponse({"error": type(exc).__name__, "message": str(exc)}, status_code=status)


async def _call(fn, *args):
    try:
        return _json(await run_in_threadpool(fn, *args))
    except ValueError as exc:
        return _err(exc, 400)
    except Exception as exc:
        return _err(exc)


def _int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _inst(request):
    """Instance selected in the header (?inst=id). None = demo / single .env instance."""
    return instances.resolve(request.query_params.get("inst"))


def _db(request):
    """Database selected in the header (?db=name). None = the whole instance."""
    return scope.norm(request.query_params.get("db"))


def _inst_id(request):
    i = _inst(request)
    return i["id"] if i else None


def _download(text, filename, media="application/xml"):
    if not text:
        return JSONResponse({"error": "NotAvailable", "message": "Nothing to download."}, status_code=404)
    return Response(text, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _no_xml(d):
    d = dict(d)
    d.pop("plan_xml", None)
    return d


# ---------------------------------------------------------------- pages
async def index(request):
    return FileResponse(BASE_DIR / "web" / "index.html")


async def meta(request):
    return _json({"live_source": live_health.live_source(), "repo_demo": repository.demo_mode(),
                  "rca_source": rca.db.rca_source(), "version": "0.8.2"})


# ---------------------------------------------------------------- instances
async def inst_list(request):
    return await _call(lambda: {"instances": instances.list_all(), "manageable": not repository.demo_mode()})


async def inst_add(request):
    spec = await request.json()
    return await _call(instances.add, spec)


async def inst_test(request):
    spec = await request.json()
    return await _call(instances.test, spec)


async def inst_update(request):
    changes = await request.json()
    return await _call(instances.update, _int(request.path_params["iid"]), changes)


async def inst_remove(request):
    return await _call(instances.remove, _int(request.path_params["iid"]))


# ---------------------------------------------------------------- live
def _overview(inst, db=None):
    snap = scope.filter_snapshot(blockwatch.get_snapshot(inst), db)
    waits = live_health.get_waits(15, inst)
    longq = scope.filter_long(live_health.get_long_running(30, inst), db)
    dls = live_health.get_deadlocks(24, 20, inst)
    inc = repository.detect_incidents(24, 5, inst["id"] if inst else None)
    return {"server": snap["server_name"], "instance": instances.public(inst), "database_scope": db,
            "blocking": {"detected": snap["blocking_detected"], "chains": snap["chain_count"],
                         "sessions_blocked": snap["sessions_blocked_total"]},
            "waits": {"mode": waits["mode"], "top": (waits["delta"] or waits["cumulative"])[:6],
                      "domain_share_pct": waits["domain_share_pct"], "cpu_hint": waits.get("cpu_hint")},
            "long_running": longq["queries"][:5], "deadlocks_24h": len(dls["deadlocks"]),
            "live_domains": live_health.overview(snap, waits, longq, dls),
            "incidents": inc["incidents"][:5],
            "collector": {**{k: v for k, v in repository.COLLECTOR.status().items() if k != "instances"},
                          "instance": repository.COLLECTOR.status()["instances"].get(str(inst["id"])) if inst else None}}


async def overview(request):
    return await _call(_overview, _inst(request), _db(request))


async def snapshot(request):
    db = _db(request)
    return await _call(lambda i: scope.filter_snapshot(blockwatch.get_snapshot(i), db), _inst(request))


async def session_list(request):
    return await _call(sessions.get_sessions, request.query_params.get("mode", "blocking"), _inst(request), True, _db(request))


async def waits(request):
    return await _call(live_health.get_waits, 15, _inst(request))


async def long_running(request):
    db = _db(request)
    return await _call(lambda m, i: scope.filter_long(live_health.get_long_running(m, i), db),
                       _int(request.query_params.get("min"), 30), _inst(request))


async def live_plan(request):
    inst = _inst(request)
    return await _call(lambda sid: _no_xml(live_health.get_live_plan(sid, inst)), _int(request.path_params["sid"]))


async def live_plan_file(request):
    sid = _int(request.path_params["sid"])
    try:
        p = await run_in_threadpool(live_health.get_live_plan, sid, _inst(request))
    except Exception as exc:
        return _err(exc)
    return _download(p.get("plan_xml"), f"session_{sid}.sqlplan")


async def deadlocks(request):
    return await _call(live_health.get_deadlocks, _int(request.query_params.get("hours"), 24), 20, _inst(request))


async def deadlock_file(request):
    i = _int(request.path_params["i"])
    xml = await run_in_threadpool(live_health.get_deadlock_xml, i, _int(request.query_params.get("hours"), 24), 20,
                                  _inst(request))
    return _download(xml, f"deadlock_{i}.xdl")


async def qs_dbs(request):
    inst = _inst(request)
    return await _call(lambda: {"databases": live_health.qs_databases(inst), "source": live_health.live_source()})


async def qs_top(request):
    q = request.query_params
    return await _call(live_health.qs_top, q.get("db", ""), _int(q.get("hours"), 24), 25, _inst(request))


async def qs_plan(request):
    q, inst = request.query_params, _inst(request)
    return await _call(lambda: _no_xml(live_health.qs_plan(q.get("db", ""), _int(q.get("plan")), inst)))


async def qs_plan_file(request):
    q = request.query_params
    try:
        p = await run_in_threadpool(live_health.qs_plan, q.get("db", ""), _int(q.get("plan")), _inst(request))
    except Exception as exc:
        return _err(exc)
    return _download(p.get("plan_xml"), f"querystore_plan_{q.get('plan')}.sqlplan")


# ---------------------------------------------------------------- incident engine
async def incidents(request):
    return await _call(repository.detect_incidents, _int(request.query_params.get("hours"), 24), 5, _inst_id(request))


async def incident(request):
    q = request.query_params
    if not (q.get("begin") and q.get("end")):
        return JSONResponse({"error": "BadRequest", "message": "begin and end (UTC) are required"}, 400)
    return await _call(repository.analyze_window, q["begin"], q["end"], _inst_id(request), _db(request))


async def stored_plan(request):
    return await _call(lambda: _no_xml(repository.stored_plan(_int(request.path_params["snap"]),
                                                             _int(request.path_params["sid"]))))


async def stored_plan_file(request):
    snap, sid = _int(request.path_params["snap"]), _int(request.path_params["sid"])
    p = await run_in_threadpool(repository.stored_plan, snap, sid)
    return _download(p.get("plan_xml"), f"incident_s{snap}_session{sid}.sqlplan")


# ---------------------------------------------------------------- domain pages
async def database_list(request):
    return await _call(lambda i: {"databases": scope.list_databases(i)}, _inst(request))


async def domain_page(request):
    return await _call(domains.page, request.path_params["slug"], _inst(request), _db(request))


# ---------------------------------------------------------------- plain English
async def ask_route(request):
    body = await request.json()
    return await _call(ask.ask, str(body.get("q") or "")[:500], request.query_params.get("inst"), _db(request))


async def when_route(request):
    return await _call(ask.when, (request.query_params.get("text") or "")[:200])


# ---------------------------------------------------------------- legacy RCA v1
async def rca_status(request):
    return await _call(rca.status)


async def rca_captures(request):
    return await _call(rca.list_captures, request.query_params.get("database") or None,
                       _int(request.query_params.get("limit"), 30))


async def rca_incident(request):
    return await _call(rca.get_incident, _int(request.path_params["cid"]))


async def rca_execution(request):
    return await _call(rca.get_execution, _int(request.path_params["cid"]), _int(request.path_params["eid"]))


async def rca_plan(request):
    cid, pid = _int(request.path_params["cid"]), _int(request.path_params["pid"])
    xml = await run_in_threadpool(rca.get_plan_xml, cid, pid)
    return _download(xml, f"RCA_Capture{cid}_Plan{pid}.sqlplan")


async def rca_report(request):
    cid = _int(request.path_params["cid"])
    try:
        html = await run_in_threadpool(rca.get_report_html, cid)
    except Exception as exc:
        return HTMLResponse(f"<p>Could not render the certified report: {type(exc).__name__}</p>", status_code=500)
    if not html:
        sample = {93: "RCA_Sample_93_Spill_Expanded.html", 95: "RCA_Sample_95_Blocking.html"}.get(cid)
        path = BASE_DIR / "fixtures" / sample if sample else None
        if path and path.exists():
            return HTMLResponse(path.read_text(encoding="utf-8"))
        return HTMLResponse("<p>No certified HTML report is available for this capture.</p>", status_code=404)
    return HTMLResponse(html)


# ---------------------------------------------------------------- alerts / collector
async def alert_status(request):
    return await _call(lambda: {**alerts.status(), "collector": repository.COLLECTOR.status()})


async def alert_test(request):
    return await _call(alerts.send_test, _inst(request))


async def alert_last(request):
    p = alerts.LAST_HTML
    return HTMLResponse(p.read_text(encoding="utf-8") if p.exists() else "<p style='font-family:Segoe UI'>No alert has been sent yet.</p>")


async def alert_preview(request):
    """What a blocking alert email would look like right now for the selected instance, without sending it."""
    inst = _inst(request)

    def build():
        snap = blockwatch.get_snapshot(inst)
        if not snap["chains"]:
            return (f"<p style='font-family:Segoe UI'>No blocking on {snap['server_name']} right now, "
                    f"so there is nothing to preview.</p>")
        return alerts.blocking_email(snap["chains"][0], snap["server_name"])[1]
    try:
        return HTMLResponse(await run_in_threadpool(build))
    except Exception as exc:
        return HTMLResponse(f"<p>{type(exc).__name__}: {exc}</p>", status_code=500)


@asynccontextmanager
async def lifespan(app):
    if not repository.demo_mode():
        try:
            instances.ensure_default()
        except Exception as exc:
            print(f"  could not register the default instance: {exc}")
        if os.getenv("COLLECT_ENABLED", "true").lower() in ("1", "true", "yes"):
            repository.COLLECTOR.start()
    if alerts.cfg()["enabled"]:
        alerts.MONITOR.start()
    yield
    repository.COLLECTOR.stop_flag.set()
    alerts.MONITOR.stop()


app = Starlette(lifespan=lifespan, routes=[
    Route("/", index),
    Route("/api/meta", meta),
    Route("/api/instances", inst_list),
    Route("/api/instances", inst_add, methods=["POST"]),
    Route("/api/instances/test", inst_test, methods=["POST"]),
    Route("/api/instances/{iid:int}", inst_update, methods=["PATCH"]),
    Route("/api/instances/{iid:int}", inst_remove, methods=["DELETE"]),
    Route("/api/overview", overview),
    Route("/api/snapshot", snapshot),
    Route("/api/sessions", session_list),
    Route("/api/waits", waits),
    Route("/api/long", long_running),
    Route("/api/live-plan/{sid:int}", live_plan),
    Route("/api/live-plan/{sid:int}/download", live_plan_file),
    Route("/api/deadlocks", deadlocks),
    Route("/api/deadlock/{i:int}/download", deadlock_file),
    Route("/api/qs/dbs", qs_dbs),
    Route("/api/qs/top", qs_top),
    Route("/api/qs/plan", qs_plan),
    Route("/api/qs/plan/download", qs_plan_file),
    Route("/api/domain/{slug}", domain_page),
    Route("/api/databases", database_list),
    Route("/api/ask", ask_route, methods=["POST"]),
    Route("/api/when", when_route),
    Route("/api/incidents", incidents),
    Route("/api/incident", incident),
    Route("/api/stored-plan/{snap:int}/{sid:int}", stored_plan),
    Route("/api/stored-plan/{snap:int}/{sid:int}/download", stored_plan_file),
    Route("/api/rca/status", rca_status),
    Route("/api/rca/captures", rca_captures),
    Route("/api/rca/incident/{cid:int}", rca_incident),
    Route("/api/rca/execution/{cid:int}/{eid:int}", rca_execution),
    Route("/api/rca/plan/{cid:int}/{pid:int}", rca_plan),
    Route("/rca/report/{cid:int}", rca_report),
    Route("/api/alerts/status", alert_status),
    Route("/api/alerts/test", alert_test, methods=["POST"]),
    Route("/api/alerts/last", alert_last),
    Route("/api/alerts/preview", alert_preview),
])

def _already_running() -> str | None:
    """A second console must not start: it would run a second collector and duplicate every snapshot."""
    import json as _json
    import socket
    import urllib.request
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sk:
        sk.settimeout(1)
        if sk.connect_ex((HOST, PORT)) != 0:
            return None
    try:
        meta = _json.loads(urllib.request.urlopen(f"http://{HOST}:{PORT}/api/meta", timeout=3).read())
        return f"RCA Command Center v{meta.get('version', '?')}"
    except Exception:
        return "another program"


if __name__ == "__main__":
    other = _already_running()
    if other:
        print(f"Port {PORT} is already in use by {other}, so this console was not started (a second one would")
        print("  run a second collector). Use the one that is running, or stop it first:")
        print(f"  Get-NetTCPConnection -LocalPort {PORT} -State Listen | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force }}")
        raise SystemExit(1)
    print(f"RCA Command Center v0.8.2: http://{HOST}:{PORT}  (Ctrl+C to stop)")
    print(f"  live source: {live_health.live_source()} | repository: {'demo' if repository.demo_mode() else 'RCACommandCenter'}"
          f" | RCA v1 history: {rca.db.rca_source()} | alerts: {'on' if alerts.cfg()['enabled'] else 'off'}")
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
