<#
  RCA Command Center - capture every page for your article and video
  SQL-IT-Tech Solutions | Louis Achungo

  Run in a SECOND PowerShell window while the console is running (python .\dashboard.py).
  It opens its own hidden browser (your Chrome or Edge), reads every page, and writes to
  C:\Labs\sql-blocking-mcp\captures\<date_time>\ :
    001_overview.png ... 0NN_ask_*.png every page in the sidebar (new pages included automatically),
                                       every sub-tab, incident, deadlock graph, plan and KILL-script panel
    index.html                         contact sheet with a caption for each screenshot
    rca_command_center_walkthrough.mp4 (or .webm) a recorded walkthrough of every page
  It only reads pages and types questions; it changes nothing on SQL Server.

    powershell -ExecutionPolicy Bypass -File C:\Labs\sql-blocking-mcp\capture_rcacc.ps1
    ... -NoVideo        screenshots only
    ... -VideoOnly      the walkthrough only
#>
param(
    [string]$Target = "C:\Labs\sql-blocking-mcp",
    [switch]$NoVideo,
    [switch]$VideoOnly
)
# Native tools (python, pip) write notices to stderr; Windows PowerShell 5.1 must not treat those as fatal.
$ErrorActionPreference = "Continue"
$py = "$Target\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Host "No virtual environment at $Target\.venv" -ForegroundColor Red; exit 1 }
Set-Location $Target

# 1. Playwright present? (checked without raising an error)
& $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('playwright') else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Playwright (browser automation, about 40 MB, one time)..." -ForegroundColor Cyan
    & $py -m pip install --quiet --disable-pip-version-check playwright 2>&1 | Out-Host
    & $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('playwright') else 1)"
    if ($LASTEXITCODE -ne 0) { Write-Host "Playwright did not install. Run: $py -m pip install playwright" -ForegroundColor Red; exit 1 }
}

# 2. A browser to drive: your Chrome or Edge, otherwise Playwright's own Chromium
$hasBrowser = (Test-Path "$env:ProgramFiles\Google\Chrome\Application\chrome.exe") -or
              (Test-Path "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") -or
              (Test-Path "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") -or
              (Test-Path "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe") -or
              (Test-Path "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
if (-not $hasBrowser) {
    Write-Host "No Chrome or Edge found: downloading Playwright's Chromium (one time)..." -ForegroundColor Cyan
    & $py -m playwright install chromium 2>&1 | Out-Host
}

# 3. Capture
$captureArgs = @()
if ($NoVideo)   { $captureArgs += "--no-video" }
if ($VideoOnly) { $captureArgs += "--video-only" }
& $py .\capture.py @captureArgs
if ($LASTEXITCODE -ne 0) { Write-Host "Capture stopped (see the message above)." -ForegroundColor Red; exit 1 }

# 4. Open the result
$latest = Get-ChildItem "$Target\captures" -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($latest) {
    Write-Host "Saved in $($latest.FullName)" -ForegroundColor Green
    $index = Join-Path $latest.FullName "index.html"
    if (Test-Path $index) { Start-Process $index }
    Start-Process $latest.FullName
}
