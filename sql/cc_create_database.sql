/* =====================================================================
   RCA Command Center - repository database  (v0.4)
   SQL-IT-Tech Solutions | Louis Achungo

   Creates RCACommandCenter and its tables. Safe to re-run: it only creates
   what is missing and never drops or changes existing data.
   Run on YOURPC\SQL01 (sysadmin or dbcreator for the first run).
   ===================================================================== */
USE master;
SET NOCOUNT ON;
IF DB_ID(N'RCACommandCenter') IS NULL
BEGIN
    CREATE DATABASE RCACommandCenter;
    ALTER DATABASE RCACommandCenter SET RECOVERY SIMPLE;
    ALTER DATABASE RCACommandCenter SET READ_COMMITTED_SNAPSHOT ON;   -- console readers never block the collector
    ALTER DATABASE RCACommandCenter SET QUERY_STORE = ON;
END
GO
USE RCACommandCenter;
GO
IF SCHEMA_ID(N'cc') IS NULL EXEC (N'CREATE SCHEMA cc AUTHORIZATION dbo;');
GO

/* One row per collection cycle */
IF OBJECT_ID(N'cc.Snapshot', N'U') IS NULL
CREATE TABLE cc.Snapshot
(
    SnapshotID      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_Snapshot PRIMARY KEY,
    CapturedUTC     datetime2(3)  NOT NULL,
    ServerName      sysname       NOT NULL,
    IntervalSec     decimal(9,1)  NULL,
    BlockingChains  int           NOT NULL CONSTRAINT DF_cc_Snapshot_BC DEFAULT 0,
    SessionsBlocked int           NOT NULL CONSTRAINT DF_cc_Snapshot_SB DEFAULT 0,
    LongRunning     int           NOT NULL CONSTRAINT DF_cc_Snapshot_LR DEFAULT 0,
    SignalWaitPct   decimal(5,1)  NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_cc_Snapshot_Captured')
    CREATE INDEX IX_cc_Snapshot_Captured ON cc.Snapshot (CapturedUTC);
GO

/* Wait statistics accumulated during each interval (benign waits excluded) */
IF OBJECT_ID(N'cc.WaitDelta', N'U') IS NULL
CREATE TABLE cc.WaitDelta
(
    SnapshotID  bigint        NOT NULL CONSTRAINT FK_cc_WaitDelta_Snapshot REFERENCES cc.Snapshot (SnapshotID),
    WaitType    nvarchar(60)  NOT NULL,
    Domain      varchar(40)   NULL,
    Category    nvarchar(60)  NULL,
    WaitMs      bigint        NOT NULL,
    SignalMs    bigint        NOT NULL,
    Tasks       bigint        NOT NULL,
    CONSTRAINT PK_cc_WaitDelta PRIMARY KEY (SnapshotID, WaitType)
);
GO

/* Blocking chains seen at each snapshot, with BlockWatch's diagnosis */
IF OBJECT_ID(N'cc.BlockingChain', N'U') IS NULL
CREATE TABLE cc.BlockingChain
(
    BlockingChainID bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_BlockingChain PRIMARY KEY,
    SnapshotID      bigint         NOT NULL CONSTRAINT FK_cc_BlockingChain_Snapshot REFERENCES cc.Snapshot (SnapshotID),
    HeadSessionID   int            NOT NULL,
    HeadTranStarted datetime2(0)   NULL,
    Severity        varchar(10)    NOT NULL,
    Pattern         varchar(60)    NULL,
    SessionsBlocked int            NOT NULL,
    MaxWaitSec      decimal(12,1)  NULL,
    HeadLogin       nvarchar(256)  NULL,
    HeadHost        nvarchar(256)  NULL,
    HeadProgram     nvarchar(256)  NULL,
    HeadDatabase    sysname        NULL,
    TranAgeSec      int            NULL,
    IdleSec         int            NULL,
    LocksHeld       int            NULL,
    HeadStatement   nvarchar(max)  NULL,
    Objects         nvarchar(2000) NULL,
    ChainJson       nvarchar(max)  NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_cc_BlockingChain_Snapshot')
    CREATE INDEX IX_cc_BlockingChain_Snapshot ON cc.BlockingChain (SnapshotID);
GO

/* Long-running requests; the plan is stored once per (session, start time) */
IF OBJECT_ID(N'cc.LongRunning', N'U') IS NULL
CREATE TABLE cc.LongRunning
(
    LongRunningID     bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_LongRunning PRIMARY KEY,
    SnapshotID        bigint         NOT NULL CONSTRAINT FK_cc_LongRunning_Snapshot REFERENCES cc.Snapshot (SnapshotID),
    SessionID         int            NOT NULL,
    StartTime         datetime2(3)   NOT NULL,
    ElapsedSec        int            NOT NULL,
    DatabaseName      sysname        NULL,
    LoginName         nvarchar(256)  NULL,
    ProgramName       nvarchar(256)  NULL,
    HostName          nvarchar(256)  NULL,
    WaitType          nvarchar(60)   NULL,
    BlockingSessionID int            NULL,
    CpuMs             bigint         NULL,
    LogicalReads      bigint         NULL,
    ObjectName        sysname        NULL,
    QueryHash         varchar(20)    NULL,
    StatementText     nvarchar(max)  NULL,
    PlanKind          nvarchar(100)  NULL,
    PlanXml           nvarchar(max)  NULL,
    AnalysisJson      nvarchar(max)  NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_cc_LongRunning_Snapshot')
    CREATE INDEX IX_cc_LongRunning_Snapshot ON cc.LongRunning (SnapshotID) INCLUDE (SessionID, StartTime);
GO

/* Deadlocks harvested from system_health (one row per event) */
IF OBJECT_ID(N'cc.Deadlock', N'U') IS NULL
CREATE TABLE cc.Deadlock
(
    DeadlockID   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_Deadlock PRIMARY KEY,
    EventUTC     datetime2(3)   NOT NULL,
    ServerName   sysname        NOT NULL,
    VictimSpid   nvarchar(20)   NULL,
    Summary      nvarchar(1000) NULL,
    DeadlockXml  nvarchar(max)  NOT NULL,
    AnalysisJson nvarchar(max)  NULL,
    CollectedUTC datetime2(3)   NOT NULL CONSTRAINT DF_cc_Deadlock_Collected DEFAULT SYSUTCDATETIME(),
    CONSTRAINT UQ_cc_Deadlock_Event UNIQUE (ServerName, EventUTC)
);
GO

/* Every alert email sent (or attempted) */
IF OBJECT_ID(N'cc.AlertLog', N'U') IS NULL
CREATE TABLE cc.AlertLog
(
    AlertID   bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_AlertLog PRIMARY KEY,
    SentUTC   datetime2(3)   NOT NULL CONSTRAINT DF_cc_AlertLog_Sent DEFAULT SYSUTCDATETIME(),
    Kind      varchar(30)    NOT NULL,
    Subject   nvarchar(400)  NOT NULL,
    Result    nvarchar(1000) NULL,
    Ok        bit            NOT NULL,
    BodyHtml  nvarchar(max)  NULL
);
GO

/* v0.4: monitored instances (passwords are DPAPI-encrypted by the console) */
IF OBJECT_ID(N'cc.Instance', N'U') IS NULL
CREATE TABLE cc.Instance
(
    InstanceID     int IDENTITY(1,1) NOT NULL CONSTRAINT PK_cc_Instance PRIMARY KEY,
    DisplayName    nvarchar(128)   NOT NULL,
    ServerName     nvarchar(256)   NOT NULL,
    AuthMode       varchar(10)     NOT NULL CONSTRAINT CK_cc_Instance_Auth CHECK (AuthMode IN ('windows', 'sql')),
    UserName       nvarchar(128)   NULL,
    PasswordBlob   varbinary(max)  NULL,
    Environment    nvarchar(20)    NOT NULL CONSTRAINT DF_cc_Instance_Env DEFAULT N'Lab',
    IsEnabled      bit             NOT NULL CONSTRAINT DF_cc_Instance_En DEFAULT 1,
    CollectEnabled bit             NOT NULL CONSTRAINT DF_cc_Instance_Col DEFAULT 1,
    AlertEnabled   bit             NOT NULL CONSTRAINT DF_cc_Instance_Al DEFAULT 1,
    IsDefault      bit             NOT NULL CONSTRAINT DF_cc_Instance_Def DEFAULT 0,
    IsDeleted      bit             NOT NULL CONSTRAINT DF_cc_Instance_Del DEFAULT 0,
    AddedUTC       datetime2(0)    NOT NULL CONSTRAINT DF_cc_Instance_Added DEFAULT SYSUTCDATETIME()
);
GO
IF COL_LENGTH(N'cc.Snapshot', N'InstanceID') IS NULL ALTER TABLE cc.Snapshot ADD InstanceID int NULL;
IF COL_LENGTH(N'cc.Deadlock', N'InstanceID') IS NULL ALTER TABLE cc.Deadlock ADD InstanceID int NULL;
IF COL_LENGTH(N'cc.AlertLog', N'InstanceID') IS NULL ALTER TABLE cc.AlertLog ADD InstanceID int NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_cc_Snapshot_Instance')
    CREATE INDEX IX_cc_Snapshot_Instance ON cc.Snapshot (InstanceID, CapturedUTC);
GO

/* Retention: keep 14 days of snapshots (called by the collector once an hour) */
CREATE OR ALTER PROCEDURE cc.usp_Purge
    @KeepDays int = 14
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @cut datetime2(3) = DATEADD(DAY, -@KeepDays, SYSUTCDATETIME());
    DECLARE @ids TABLE (SnapshotID bigint PRIMARY KEY);
    INSERT @ids SELECT SnapshotID FROM cc.Snapshot WHERE CapturedUTC < @cut;
    DELETE w FROM cc.WaitDelta AS w JOIN @ids AS i ON i.SnapshotID = w.SnapshotID;
    DELETE b FROM cc.BlockingChain AS b JOIN @ids AS i ON i.SnapshotID = b.SnapshotID;
    DELETE l FROM cc.LongRunning AS l JOIN @ids AS i ON i.SnapshotID = l.SnapshotID;
    DELETE s FROM cc.Snapshot AS s JOIN @ids AS i ON i.SnapshotID = s.SnapshotID;
    DELETE FROM cc.Deadlock WHERE EventUTC < @cut;
    DELETE FROM cc.AlertLog WHERE SentUTC < DATEADD(DAY, -90, SYSUTCDATETIME());
END
GO

SELECT Repository = DB_NAME(), ServerName = @@SERVERNAME,
       Tables = (SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID(N'cc')),
       Result = N'RCACommandCenter is ready';
