<div align="center">

# SQL Server RCA Toolkit Command Center

### From "the app is slow" to a root cause you can defend

**The console for the [Agentic AI RCA Toolkit](https://github.com/lachungo/agentic-ai-rca-toolkit) · read-only · deterministic · MCP-ready**

SQL-IT-Tech Solutions · Louis Achungo · v0.8.2

[LinkedIn](https://www.linkedin.com/in/louis-achungo/) ·
[Portfolio](https://sql-it-techsolutions.com/) ·
[Always On Command Center](https://github.com/lachungo/sql-server-always-on-command-center)

</div>

---

> "The app is slow" is the most common ticket a DBA gets and the hardest one to answer quickly.
> RCA Toolkit Command Center lines up blocking, waits, plans, Query Store, deadlocks and the transaction log against one
> incident window and answers the question a DBA is really asked: **what is the cause, what is only a symptom,
> what started first, and what can be ruled out.**

![Live overview during a blocking incident](docs/images/01_overview_live_blocking.png)
*Lab instance during a blocking incident: the console marks Blocking as HOT. CPU is the busiest wait type,
but with fewer than 0.01 sessions waiting on it, the console calls that background noise rather than a problem.*

---

## Why I built it

At my current client I was getting "the application is slow" complaints daily. Tracing them by hand meant jumping
between blocking scripts, wait statistics, Query Store and execution plans, then correlating them in my head.
That work found parameter-sniffing procedures that went from 2.5+ hours to 8 minutes or less once their plans were
stabilised with Query Store. That became my Query Plan Stability work. RCA Toolkit Command Center is the tool I wanted on day one: the
correlation done for you, with the reasoning shown.

## Where it fits: beside your monitoring tools, not instead of them

SQL Sentry, SolarWinds DPA, Redgate Monitor and `sp_WhoIsActive` are excellent at **collecting and showing**
signals. RCA Toolkit Command Center starts where they stop: it **reasons over** the signals for one incident window.

| Question | Typical monitoring view | RCA Toolkit Command Center |
|---|---|---|
| What was wrong between 5:08 and 5:16? | Charts per metric for the period | One verdict: root cause, contributing domains, symptoms |
| Which came first? | Read it off several charts | "What started first", with same-minute signals marked as not orderable |
| Why not CPU, memory or I/O? | Not answered | A ruled-out reason for every domain |
| Is the evidence good enough? | Not answered | Evidence coverage (FULL / PARTIAL / INSUFFICIENT) and an **inconclusive** verdict when it is thin |
| A blocked query ran 12 minutes: tune it? | It shows as a long-running query | **Victims are not culprits**: lock-waiting requests are never sent for tuning |
| Who must approve ending a session? | Not covered | An approval-gated KILL script for a person to run, never run by the tool |

Keep your monitoring tool. This is the layer that explains what it shows.

---

## A 60-second tour

**Who blocks whom**, `sp_WhoIsActive` style: session, role, blocked by, duration, application, host and IP,
login, database, wait and query text.
![Who blocks whom](docs/images/02_who_blocks_whom.png)

**An approval-gated KILL script** for the head blocker: an approval header (application owner, ticket, time),
a same-session check on `login_time` (session IDs are reused), the KILL left commented out, and the
rollback-progress check. The console never runs it.
![KILL script with approval](docs/images/03_kill_script_approval.png)

**The root cause for the incident window**: verdict, score, evidence coverage, what started first, the
correlation map and the findings.
![Incident root cause](docs/images/05_incident_root_cause.png)

**Every domain that was not chosen gets a reason**, and the timeline shows how the pressure developed.
![Ruled-out domains and timeline](docs/images/06_ruled_out_and_timeline.png)

**Ask in plain English.** "Why was the app slow yesterday around 5:10pm?" becomes a time window, a set of
read-only checks and an answer, with the window and the checks shown.
![Ask about a past incident](docs/images/09_ask_yesterday_5_10pm.png)

**Scope to one database.** The verdict stays instance-wide (waits, CPU and memory are shared), and a card shows
how the selected database was involved.
![Database scope](docs/images/13_database_scope_incident.png)

More: [graphical Query Store plans](docs/images/11_query_store_plan_graph.png) ·
[deadlock graph drawn in the console](docs/images/12_deadlock_graph.png) ·
[a victim's live plan: nothing to tune](docs/images/10_victim_live_plan.png) ·
[unknown database names are flagged](docs/images/15_ask_unknown_database.png) ·
[log chain not started (FULL that behaves like SIMPLE)](docs/images/16_log_chain_not_started.png)

---

## How a root cause is decided

The engine is deterministic: the same evidence always gives the same verdict, and every verdict shows its reasons.

**Seven domains:** CPU / Scheduler, Blocking / Wait chain, I/O / Storage, Memory pressure, TempDB pressure,
Transaction log, Connectivity.
**Certified cause-and-effect edges:** CPU → I/O, Memory, TempDB; Blocking → I/O, Memory, TempDB.
I/O → TempDB is reference-only, never treated as causal.

1. **Score each domain** from waits, blocking chains, long-running requests and plan findings.
   PRIMARY = score ≥ 50 and ≥ 60% of the top score; CONTRIBUTING = score ≥ 15.
2. **Strength rule:** an upstream domain leads the investigation only if its evidence is at least as strong.
3. **Same-query rule:** if one query explains CPU and I/O, that is one problem, not CPU causing I/O.
4. **Victims are not culprits:** sessions that only waited on a lock are never named as the cause.
5. **Temporal precedence:** which domain became abnormal first. Domains first seen in the same collection are
   grouped, because their order cannot be told apart; an edge that timing contradicts is marked so.
6. **Evidence coverage:** measured in collection intervals that hold data. Missing data is never read as healthy.
7. **Ruled-out reasons** for every domain not chosen.
8. **Abstain:** when coverage is thin or no domain is strong enough, the verdict is **INCONCLUSIVE**.

### In-flight waits

`sys.dm_os_wait_stats` adds a wait only when it **ends**. During a live blocking incident the blocked sessions
are still waiting, so their lock time is missing from the wait statistics. An early version of the engine
abstained on a textbook chain for exactly this reason. The engine now also counts lock waits still in progress
from the blocking snapshots (sessions blocked × time between snapshots), and keeps the **larger** of in-flight
and completed lock time, never the sum, so nothing is counted twice.
![In-flight lock waits](docs/images/07_inflight_lock_waits.png)

---

## Safety boundary: diagnose, never act

- No KILL, plan forcing, index creation or configuration change from the console, the alerts or the MCP tools.
- Missing-index suggestions are shown for review only.
- Adding or removing instances is web-UI only, so an AI assistant cannot point the tool at a new server.
- SQL-login passwords are encrypted with Windows DPAPI and never returned to the browser or to MCP; `.env` stays out of Git.
- The console tags its own connections and excludes them from blocking and waits, and caches the expensive
  `system_health` read so it does not inflate the waits it measures.

![The Ask box declines to kill a session](docs/images/17_ask_kill_refused.png)

## Instance and database scope

The header picks the **instance** and optionally one **database**. Applications are not a scope: one application
often uses several databases, and one database often serves several applications.

| Shown per database | Instance-wide (labelled as such, never silently filtered) |
|---|---|
| Sessions and who blocks whom (plus any blocker working in another database), blocking chains, long-running queries, Query Store, data and log file I/O, log fullness and log chain, top CPU statements, the database's part in a stored incident | Wait statistics, CPU, memory, tempdb, worker threads, deadlocks, the correlation verdict |

## Pages

| Page | What it answers |
|---|---|
| Overview | Is anything wrong right now? Seven domains lit from live signals, the busiest wait area in sessions waiting, the latest incident |
| Incident analysis | Why was it slow between X and Y? Verdict, coverage, sequence, ruled-out domains, timeline, offenders, plain-English summary |
| CPU, I/O, Memory, TempDB, Transaction log, Connectivity | One page per domain: status with its reason, tiles with what healthy looks like, its waits, top contributors, where to look next |
| Who is blocking | Who blocks whom (session list with KILL scripts) and chains with diagnosis |
| Long-running & plans | Running requests with the live plan drawn and interpreted |
| Wait statistics | Waits as sessions waiting on average, mapped to domains, in plain English |
| Deadlocks | `system_health` deadlocks with the graph drawn in the console and `.xdl` download |
| Query Store & sniffing | Top queries over 1 hour to 30 days, parameter-sniffing suspects, graphical plan per plan ID, `.sqlplan` download |
| Flight recorder (v1) | Captures from the Agentic AI RCA Toolkit, read-only |
| Alerts & collector | Diagnosis emails through Outlook or Microsoft 365 SMTP, collector health |
| Instances | Add, test, enable and remove SQL Server instances |

## Architecture

```mermaid
flowchart LR
    SQL[(SQL Server instances<br/>read-only DMVs, Query Store,<br/>system_health)] --> COL[Collector<br/>every 60 s per instance]
    COL --> REPO[(RCACommandCenter<br/>snapshots, waits, chains,<br/>long-running, deadlocks)]
    REPO --> ENG[Correlation engine<br/>deterministic rules]
    SQL --> LIVE[Live readers<br/>blocking, plans, domains]
    ENG --> WEB[Web console<br/>+ Ask box]
    LIVE --> WEB
    ENG --> MCP[19 MCP tools<br/>for AI assistants]
    LIVE --> MCP
    ENG --> MAIL[Diagnosis emails]
```

Python (pyodbc, Starlette, uvicorn, MCP Python SDK), plain HTML and SVG for the UI. No AI model is needed:
the Ask box uses built-in rules, and nothing leaves the server.

### MCP tools (all read-only)

`ask_console`, `resolve_time_window`, `get_blocking_chains`, `get_head_blockers`, `explain_blocking`,
`get_session_list`, `get_long_running_queries`, `get_query_plan_analysis`, `get_wait_statistics`, `get_deadlocks`,
`query_store_top`, `query_store_plan_analysis`, `list_instances`, `detect_incidents`, `analyze_incident_window`,
`command_center_overview`, `rca_v1_list_captures`, `rca_v1_get_incident`, `rca_v1_get_execution`.
Most take optional `instance` and `database` arguments. None can kill, force, index or reconfigure, and
`get_session_list` returns no KILL scripts.

---

## Install and run (Windows)

Requirements: Windows, Python 3.12, ODBC Driver 18 for SQL Server, `sqlcmd`, a login with `VIEW SERVER STATE`
(and `VIEW DATABASE STATE` for Query Store).

```powershell
# 1. Install or upgrade (copies the code, creates the venv, creates/upgrades RCACommandCenter, runs checks)
powershell -ExecutionPolicy Bypass -File .\install_rcacc.ps1 -ZipPath .\RCA_Command_Center_v0.8.2.zip

# 2. Start the console (one per machine; a second start is refused with a clear message)
Set-Location C:\Labs\sql-blocking-mcp; .\.venv\Scripts\Activate.ps1; python .\dashboard.py
# open http://127.0.0.1:8765

# 3. Optional: MCP Inspector
npx -y @modelcontextprotocol/inspector .\.venv\Scripts\python.exe .\server.py
```

Copy `.env.example` to `.env` and set your instance and the repository database. `LIVE_SOURCE=demo` runs the
whole console on labelled demo data, with no SQL Server needed.

### Reproduce the incident from the screenshots (lab only)

`lab/run_incident_lab.ps1 -Instance "YOURPC\SQL01"` builds a multi-domain incident in a `BlockingLab` database:
an idle head blocker with an open transaction, a two-level chain, a parameter-sniffing loop and a deadlock pair.
Everything rolls back by itself. It asks you to type `LAB` first and must never be run on production.

### Capture every screen

`capture_rcacc.ps1` screenshots every page in the sidebar (new pages included automatically), every sub-tab,
incident, deadlock graph, plan and KILL-script panel, the database-scoped views and the suggested questions,
with a captioned contact sheet and an optional walkthrough video. It only reads pages.

---

## What testing taught me

Each of these came from running the tool against real incidents on the lab instance, and each is now handled:

1. **Wait statistics miss live blocking.** Waits are counted when they end, so an ongoing chain was under-scored
   and the engine abstained. Fixed with in-flight lock waits from the blocking snapshots.
2. **FULL recovery is not always FULL.** A database in FULL recovery that has never had a full backup has no log
   chain: SQL Server clears its log at checkpoint, and `BACKUP LOG` fails with error 4214. The console now shows
   "log chain not started" instead of warning that the log will grow.
3. **Percent of total waits misleads on a quiet server.** 82% of almost nothing is still almost nothing. Waits are
   described as sessions waiting on average, and a domain turns HOT only when users would feel it.
4. **Two collectors double every snapshot.** Coverage is measured in time buckets, and the console refuses to
   start twice.

## Status and honesty

Built and tested on one SQL Server lab instance with deliberately created incidents. It is not yet measured on a
production estate, and I do not claim accuracy figures I have not measured.

## Roadmap

- The collector as a Windows service, independent of the console
- A test suite of known incidents (positive and negative controls) to measure false positives
- Plan regression analysis: good vs bad plan, parameters, CPU, reads, duration
- Availability Group and replication domains
- Fleet view, role-based access, audit trail and SQL text redaction

---

**Louis Achungo** · Senior SQL Server DBA / Architect · SQL-IT-Tech Solutions
LinkedIn: [linkedin.com/in/louis-achungo](https://www.linkedin.com/in/louis-achungo) ·
Portfolio: [sql-it-techsolutions.com](https://sql-it-techsolutions.com/) ·
Related: [Agentic AI RCA Toolkit](https://github.com/lachungo/agentic-ai-rca-toolkit) ·
[Always On Command Center](https://github.com/lachungo/sql-server-always-on-command-center)

Copyright (c) 2026 Louis Achungo.
