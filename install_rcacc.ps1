<#
  RCA Command Center v0.8.2 - installer / upgrader
  SQL-IT-Tech Solutions | Louis Achungo

  What it does (in this order):
    1. Unpacks the zip and copies the code into the target folder
       (every replaced file is backed up to .\backup_<timestamp>\; .venv is untouched; lab\ files are added/updated)
    2. Keeps your current .env if it is already a v0.3+ configuration (use -Reconfigure to rewrite it)
    3. Installs/updates the Python packages
    4. Upgrades the RCACommandCenter database (adds cc.Instance and InstanceID columns; never drops data)
    5. Optionally builds the multi-domain incident lab (dbo.OrdersBig) in BlockingLab
    6. Checks: imports, instance registration, live connection, collector, RCA v1 history,
       and the new plain-English questions (v0.5)

  Stop the console first (Ctrl+C in its window; the installer also stops anything still listening on port 8765), then run in PowerShell 7 or Windows PowerShell:
    $dl = Join-Path $env:OneDrive "Documents\file downloads"
    powershell -ExecutionPolicy Bypass -File "$dl\install_rcacc.ps1" -ZipPath "$dl\RCA_Command_Center_v0.8.2.zip"
#>
param(
    [Parameter(Mandatory = $true)][string]$ZipPath,
    [string]$Target   = "C:\Labs\sql-blocking-mcp",
    [string]$Instance = "YOURPC\SQL01",
    [switch]$Reconfigure
)
$ErrorActionPreference = "Stop"
function Step($t) { Write-Host "`n===== $t =====" -ForegroundColor Cyan }

if (-not (Test-Path $ZipPath)) { throw "Zip not found: $ZipPath" }
if (-not (Test-Path "$Target\.venv\Scripts\python.exe")) { throw "No virtual environment at $Target\.venv - run the BlockWatch setup first." }
$py = "$Target\.venv\Scripts\python.exe"

# ---------------------------------------------------------------- 0. stop a running console
Step "0. Stop any console still running on port 8765"
$old = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue
if ($old) { $old | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; if ($p) { "Stopping $($p.ProcessName) (PID $($p.Id), started $($p.StartTime))"; Stop-Process -Id $p.Id -Force } } }
else { "Nothing running on port 8765." }

# ---------------------------------------------------------------- 1. code
Step "1. Copy code"
$stage = Join-Path $env:TEMP ("rcacc_" + (Get-Date -Format yyyyMMddHHmmss))
Expand-Archive -Path $ZipPath -DestinationPath $stage -Force
$src = Get-ChildItem $stage -Recurse -Filter "server.py" | Select-Object -First 1 | ForEach-Object { $_.DirectoryName }
if (-not $src) { throw "server.py not found inside the zip." }
$backup = Join-Path $Target ("backup_" + (Get-Date -Format yyyyMMdd_HHmmss))
New-Item -ItemType Directory -Path $backup -Force | Out-Null
$files = Get-ChildItem $src -Recurse -File | Where-Object { $_.Name -ne ".env" }
foreach ($f in $files) {
    $rel  = $f.FullName.Substring($src.Length).TrimStart('\')
    $dest = Join-Path $Target $rel
    if (Test-Path $dest) {
        $bdest = Join-Path $backup $rel
        New-Item -ItemType Directory -Path (Split-Path $bdest) -Force | Out-Null
        Copy-Item $dest $bdest -Force
    }
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    Copy-Item $f.FullName $dest -Force
}
"Copied $($files.Count) files. Previous versions saved in $backup"

# ---------------------------------------------------------------- 2. .env
Step "2. Configuration (.env)"
$envPath = Join-Path $Target ".env"
$envText = if (Test-Path $envPath) { Get-Content $envPath -Raw } else { "" }
if (-not $Reconfigure -and $envText -match "(?m)^REPO_SQL_SERVER=\S") {
    "Existing v0.3+ .env kept (alerts, repository and instance settings unchanged). Use -Reconfigure to rewrite it."
} else {
    if (Test-Path $envPath) { Copy-Item $envPath (Join-Path $backup ".env.previous") -Force; "Old .env saved as $backup\.env.previous" }
    $method = Read-Host "Alert email method: [o]utlook desktop (classic), [s]mtp (Microsoft 365), [f]ile only (Enter = o)"
    $method = switch -Regex ($method) { '^s' { "smtp" } '^f' { "file" } default { "outlook" } }
    $alertTo = Read-Host "Send alerts to (Enter = you@yourdomain.com)"
    if ([string]::IsNullOrWhiteSpace($alertTo)) { $alertTo = "you@yourdomain.com" }
    $mailbox = "you@yourdomain.com"
    $smtpPwd = ""
    if ($method -eq "smtp") {
        $sec = Read-Host "SMTP password (or app password) for $mailbox" -AsSecureString
        $smtpPwd = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
    @"
# ---------- Default monitored instance (more instances: Instances page) ----------
LIVE_SOURCE=sql
SQL_SERVER=$Instance
SQL_DATABASE=master
SQL_AUTH=windows
SQL_USER=
SQL_PASSWORD=
SQL_DRIVER=ODBC Driver 18 for SQL Server
SQL_APP_NAME=SQL-IT-Tech BlockWatch MCP

# ---------- RCACommandCenter repository (collector writes here) ----------
REPO_SQL_SERVER=$Instance
REPO_SQL_DATABASE=RCACommandCenter
REPO_SQL_AUTH=windows
COLLECT_ENABLED=true
COLLECT_INTERVAL_SEC=60
COLLECT_LONG_SEC=30
COLLECT_KEEP_DAYS=14

# ---------- RCA Toolkit v1 history (read-only) ----------
RCA_SOURCE=auto
RCA_SQL_SERVER=$Instance
RCA_SQL_DATABASE=dbamaint
RCA_SQL_AUTH=windows
RCA_TIMEZONE=Eastern Standard Time

# ---------- Alert emails ----------
ALERT_ENABLED=true
ALERT_METHOD=$method
ALERT_TO=$alertTo
ALERT_OUTLOOK_ACCOUNT=$mailbox
ALERT_FROM=$mailbox
SMTP_HOST=smtp.office365.com
SMTP_PORT=587
SMTP_USER=$mailbox
SMTP_PASSWORD=$smtpPwd
ALERT_INTERVAL_SEC=60
ALERT_COOLDOWN_MIN=30
ALERT_BLOCKING_WAIT_SEC=60
ALERT_LONG_RUNNING_SEC=300
ALERT_DEADLOCKS=true
"@ | Set-Content -Path $envPath -Encoding utf8
    $smtpPwd = $null
    "New .env written for $Instance, alerts via $method to $alertTo."
}

# ---------------------------------------------------------------- 3. packages
Step "3. Python packages"
& $py -m pip install --quiet --upgrade -r "$Target\requirements.txt"
& $py -m pip list 2>$null | Select-String -Pattern "^(mcp|pyodbc|python-dotenv|starlette|uvicorn|pywin32) "

# ---------------------------------------------------------------- 4. repository upgrade
Step "4. Upgrade RCACommandCenter on $Instance"
sqlcmd -S $Instance -E -C -b -i "$Target\sql\cc_create_database.sql"
if ($LASTEXITCODE -ne 0) { throw "Upgrading RCACommandCenter failed (see the error above)." }

# ---------------------------------------------------------------- 5. incident lab
Step "5. Multi-domain incident lab (optional)"
$ans = Read-Host "Build the incident lab table dbo.OrdersBig (1M rows, ~1 min) in BlockingLab on $Instance? [y/N]"
if ($ans -match '^y') {
    sqlcmd -S $Instance -E -C -b -i "$Target\lab\10_incident_lab_setup.sql"
    if ($LASTEXITCODE -ne 0) { "Lab setup failed - see above. (Is BlockingLab on $Instance? Run lab\01_setup_blockinglab.sql first.)" }
} else { "Skipped. You can run it later: sqlcmd -S $Instance -E -C -i lab\10_incident_lab_setup.sql" }

# ---------------------------------------------------------------- 6. checks
Set-Location $Target
Step "6a. Imports"
& $py -c "import server, dashboard, instances; print('MCP server:', type(server.mcp).__name__, '| tools ready')"
Step "6b. Instance registry"
& $py -c "import instances; instances.ensure_default(); [print(' ', i['id'], i['name'], i['environment'], 'collect' if i['collect'] else '', 'alerts' if i['alerts'] else '', '(default)' if i['is_default'] else '') for i in instances.list_all()]"
Step "6c. Live connection + wait statistics (default instance)"
& $py -c "import instances, live_health as lh; i = instances.resolve(None); w = lh.get_waits(15, i); print('Instance:', i['name'], '| waits mode:', w['mode'], '| top:', [x['wait_type'] for x in w['cumulative'][:3]])"
Step "6d. Collector (two cycles, 5s apart)"
& $py -c "import time, repository as r; print(r.COLLECTOR.collect_once()); time.sleep(5); print(r.COLLECTOR.collect_once())"
Step "6e. RCA Toolkit v1 history (dbamaint)"
& $py -c "import json, rca; print(json.dumps(rca.status(), default=str))"
Step "6e2. Query Store read (datetimeoffset fix, v0.5.1)"
& $py -c "import instances, live_health as lh; i = instances.resolve(None); dbs = lh.qs_databases(i); print('Query Store databases:', dbs); r = lh.qs_top(dbs[0], 24, 5, i) if dbs else None; print('Top queries read OK from', dbs[0], ':', len(r['queries'])) if r else print('No Query Store database to test.')"
Step "6e3. Deadlock graph data (v0.5.2)"
& $py -c "import instances, live_health as lh; i = instances.resolve(None); d = lh.get_deadlocks(168, 5, i)['deadlocks']; g = d[0]['graph'] if d else None; print('Deadlocks (7 days):', len(d)); print('Latest graph:', len(g['processes']), 'sessions,', len(g['resources']), 'resources,', len(g['edges']), 'edges | statements:', [ (p['statement'] or '')[:40] for p in g['processes'] ]) if g else print('No deadlock to draw yet.')"
Step "6e4. Seven-domain pages (v0.6)"
& $py -c "import instances, domains; i = instances.resolve(None); [print(f'  {s:<13}', (p := domains.page(s, i))['status'], '|', p['headline'], '| could not read:' if p['errors'] else '', '; '.join(p['errors'])) for s in domains.BUILDERS]"
Step "6e5. Session list and Query Store plan graph (v0.7)"
& $py -c "import instances, sessions; i = instances.resolve(None); d = sessions.get_sessions('active', i); print('Sessions running or holding a transaction:', len(d['sessions']), '| head blockers:', d['head_blockers'], '| blocked:', d['blocked']); [print('  ', r['session_id'], r['role'], r['program_name'], r['ip_address'], r['duration']) for r in d['sessions'][:5]]"
& $py -c "import instances, live_health as lh; i = instances.resolve(None); dbs = lh.qs_databases(i); db = 'BlockingLab' if 'BlockingLab' in dbs else (dbs[0] if dbs else None); q = lh.qs_top(db, 72, 5, i)['queries'] if db else []; p = lh.qs_plan(db, q[0]['plans'][0]['plan_id'], i) if q else None; t = (p or {}).get('analysis', {}).get('tree') or []; print('Query Store', db, '| queries (3 days):', len(q), '| plan graph statements:', len(t), '| root operator:', t[0]['root']['op'] if t else '-')"
Step "6e6. Correlation engine v0.5: today's lab incident re-analysed (in-flight lock waits)"
& $py -c "import instances, repository as r; i = instances.resolve(None); inc = r.detect_incidents(24, 5, i['id'] if i else None)['incidents']; [print('  ', x['start_utc'], '->', x['end_utc'], '|', x['label'], '|', (lambda a: (a.get('verdict') or {}).get('display', a.get('message')) + ' ' + str((a.get('verdict') or {}).get('role', '')) + ' score ' + str((a.get('verdict') or {}).get('score', '')))(r.analyze_window(x['start_utc'], x['end_utc'], i['id'] if i else None))) for x in inc[:3]]"
Step "6e7. Database scope (v0.8)"
& $py -c "import instances, scope, ask; i = instances.resolve(None); dbs = scope.list_databases(i); print('User databases:', ', '.join(dbs)); db = 'BlockingLab' if 'BlockingLab' in dbs else (dbs[0] if dbs else None); r = ask.ask('why is ' + db + ' slow', None) if db else None; print('Q: why is', db, 'slow?'); print('A:', r['understood'] if r else '-'); print('  ', r['headline'] if r else '')"
Step "6f. Plain-English questions (v0.5)"
& $py -c "import ask, time; print('Local time zone:', time.tzname[time.daylight and time.localtime().tm_isdst]); w = ask.when('yesterday 3pm to 3:30'); print('yesterday 3pm to 3:30 ->', w['begin_local'], 'to', w['end_local'], '| UTC', w['begin_utc'], 'to', w['end_utc'])"
& $py -c "import ask; r = ask.ask('who is blocking?'); print('Q: who is blocking?'); print('A:', r['headline'])"

Remove-Item $stage -Recurse -Force
Step "Done"
"Start the console:"
"  Set-Location $Target; .\.venv\Scripts\Activate.ps1; python .\dashboard.py"
"Then open http://127.0.0.1:8765/   (type a question in the Ask box at the top of any page)"
"Capture screenshots + video for the article (second window, console running):"
"  powershell -ExecutionPolicy Bypass -File $Target\capture_rcacc.ps1"
"Incident lab (with the console running):  .\lab\run_incident_lab.ps1 -Instance `"$Instance`""
