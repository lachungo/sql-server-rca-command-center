<#
  RCA Command Center - multi-domain incident lab   (LAB ONLY, never production)
  SQL-IT-Tech Solutions | Louis Achungo

  Creates ONE realistic incident with several domains at once, so the console can
  investigate it end to end:
    T+0s    Head blocker: opens a transaction, updates Orders 1-100, then WAITFORs (holds locks)
    T+5s    Victims: a reader, a writer, and a 2nd-level chain (B blocked by head, C blocked by B)
    T+30s   Parameter-sniffing workload: plan compiled for a small customer, then reused in a loop
            for the 40%-of-rows customer (key lookups, bad estimates, likely sort spill)
    T+90s   Deadlock: two sessions update Customers/Orders in opposite order
  Everything rolls back by itself. After it ends, open Incident analysis in the console.

  Usage (normal PowerShell, console running so the collector records it):
    .\lab\run_incident_lab.ps1 -Instance "YOURPC\SQL01"
#>
param(
    [Parameter(Mandatory = $true)][string]$Instance,
    [int]$HoldMinutes = 5
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$tmp  = Join-Path $env:TEMP "rcacc_lab"
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

Write-Host "This creates blocking, a heavy query and a deadlock on $Instance in BlockingLab." -ForegroundColor Yellow
$ok = Read-Host "Type LAB to confirm this is a lab instance"
if ($ok -ne "LAB") { "Cancelled."; exit 1 }

# Lab objects present?
$check = sqlcmd -S $Instance -E -C -d BlockingLab -h -1 -W -Q "SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID('dbo.OrdersBig') IS NULL OR OBJECT_ID('dbo.Orders') IS NULL THEN 0 ELSE 1 END;"
if (($check | Select-Object -Last 1).Trim() -ne "1") {
    "Lab objects missing: running 10_incident_lab_setup.sql first (about a minute)..."
    sqlcmd -S $Instance -E -C -b -i (Join-Path $here "10_incident_lab_setup.sql")
    if ($LASTEXITCODE -ne 0) { throw "Lab setup failed." }
}

$hold  = "00:{0:D2}:00" -f $HoldMinutes
$loopS = [int](($HoldMinutes * 60) + 30)
$scripts = [ordered]@{
  "A_head_blocker" = @"
SET NOCOUNT ON; BEGIN TRANSACTION;
UPDATE dbo.Orders SET Status = 'PROCESSING' WHERE OrderID BETWEEN 1 AND 100;
WAITFOR DELAY '$hold';
ROLLBACK;
"@
  "B_middle" = @"
SET NOCOUNT ON; BEGIN TRANSACTION;
UPDATE dbo.Customers SET LastOrderDate = SYSDATETIME() WHERE CustomerID = 1;
SELECT OrderID, Status FROM dbo.Orders WHERE OrderID = 50;
WAITFOR DELAY '00:00:20';
ROLLBACK;
"@
  "C_second_level" = "SET NOCOUNT ON; SELECT CustomerID, CustomerName FROM dbo.Customers WHERE CustomerID = 1;"
  "D_writer" = "SET NOCOUNT ON; BEGIN TRANSACTION; UPDATE dbo.Orders SET Amount = Amount + 1 WHERE OrderID = 10; ROLLBACK;"
  "E_reader" = "SET NOCOUNT ON; SELECT COUNT(*) FROM dbo.Orders WHERE OrderID BETWEEN 40 AND 60;"
  "F_sniffing" = @"
SET NOCOUNT ON;
EXEC sp_recompile N'dbo.usp_CustomerOrderHistory';
EXEC dbo.usp_CustomerOrderHistory @CustomerRef = 'CUST-04242', @Since = '2025-12-01';   -- compiles for a small customer
DECLARE @until datetime2(0) = DATEADD(SECOND, $loopS, SYSDATETIME());
WHILE SYSDATETIME() < @until
    EXEC dbo.usp_CustomerOrderHistory @CustomerRef = 'CUST-00001', @Since = '2025-12-01';  -- reused for the whale
"@
  "G_deadlock_1" = @"
SET NOCOUNT ON; SET DEADLOCK_PRIORITY LOW; BEGIN TRANSACTION;
UPDATE dbo.Customers SET LastOrderDate = SYSDATETIME() WHERE CustomerID = 500;
WAITFOR DELAY '00:00:05';
UPDATE dbo.Orders SET Status = 'DL-TEST' WHERE OrderID = 500;
ROLLBACK;
"@
  "G_deadlock_2" = @"
SET NOCOUNT ON; BEGIN TRANSACTION;
UPDATE dbo.Orders SET Status = 'DL-TEST' WHERE OrderID = 500;
WAITFOR DELAY '00:00:05';
UPDATE dbo.Customers SET LastOrderDate = SYSDATETIME() WHERE CustomerID = 500;
ROLLBACK;
"@
}
foreach ($k in $scripts.Keys) { Set-Content -Path (Join-Path $tmp "$k.sql") -Value $scripts[$k] -Encoding utf8 }

function Start-Session($name) {
    $out = Join-Path $tmp "$name.out.txt"
    Start-Process -FilePath "sqlcmd" -WindowStyle Hidden -PassThru `
        -ArgumentList @("-S", $Instance, "-E", "-C", "-d", "BlockingLab", "-i", (Join-Path $tmp "$name.sql"), "-o", $out)
}

$start = Get-Date
$procs = @()
"{0:HH:mm:ss}  T+0s   head blocker A starts (holds locks for $HoldMinutes min)" -f (Get-Date); $procs += Start-Session "A_head_blocker"
Start-Sleep -Seconds 5
"{0:HH:mm:ss}  T+5s   victims B, D, E start; C blocked behind B" -f (Get-Date)
$procs += Start-Session "B_middle"; Start-Sleep -Seconds 2
$procs += Start-Session "C_second_level"; $procs += Start-Session "D_writer"; $procs += Start-Session "E_reader"
Start-Sleep -Seconds 23
"{0:HH:mm:ss}  T+30s  parameter-sniffing workload starts (runs ~{1} s)" -f (Get-Date), $loopS; $procs += Start-Session "F_sniffing"
Start-Sleep -Seconds 60
"{0:HH:mm:ss}  T+90s  deadlock pair starts" -f (Get-Date); $procs += Start-Session "G_deadlock_1"; $procs += Start-Session "G_deadlock_2"

"`nIncident running. Open the console now: Overview, Who is blocking, Long-running & plans, Deadlocks."
"Waiting for all lab sessions to finish (about $([math]::Ceiling($loopS/60) + 1) minutes)..."
$procs | Wait-Process -Timeout ($loopS + 120) -ErrorAction SilentlyContinue
$procs | Where-Object { -not $_.HasExited } | Stop-Process -Force -ErrorAction SilentlyContinue

$end = Get-Date
"`n{0:HH:mm:ss}  Lab finished. All transactions rolled back." -f $end
$bUtc = $start.ToUniversalTime().AddMinutes(-1).ToString("yyyy-MM-dd HH:mm:ss")
$eUtc = $end.ToUniversalTime().AddMinutes(1).ToString("yyyy-MM-dd HH:mm:ss")
"Incident window (UTC): $bUtc  ->  $eUtc"
"Open http://127.0.0.1:8765/#incident : the detected incident should be at the top of the list."
"Deadlock victim output: $(Get-Content (Join-Path $tmp 'G_deadlock_1.out.txt') -ErrorAction SilentlyContinue | Select-String 1205)"
