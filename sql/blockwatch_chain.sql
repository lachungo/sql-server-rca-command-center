/* =====================================================================
   BlockWatch MCP - blocking chain query  (v0.1)
   SQL-IT-Tech Solutions  |  https://sql-it-techsolutions.com/
   Read-only. Requires VIEW SERVER STATE. SQL Server 2016 SP1+.
   ===================================================================== */
SET NOCOUNT ON;
SET DEADLOCK_PRIORITY LOW;   -- if anything has to lose, it is the monitor
SET LOCK_TIMEOUT 5000;       -- never wait more than 5s ourselves

DECLARE @app sysname = N'SQL-IT-Tech BlockWatch MCP';

DROP TABLE IF EXISTS #nodes, #waitlock, #chain;

/* 1. Blocked requests (positive blocker ids only in v0.1) */
SELECT  r.session_id,
        r.blocking_session_id AS blocked_by
INTO    #nodes
FROM    sys.dm_exec_requests r
JOIN    sys.dm_exec_sessions s ON s.session_id = r.session_id
WHERE   r.blocking_session_id > 0
  AND   r.session_id <> @@SPID
  AND   ISNULL(s.program_name, N'') NOT LIKE @app + N'%';

/* 2. Add blockers that are not themselves blocked = head blockers */
INSERT  #nodes (session_id, blocked_by)
SELECT  DISTINCT n.blocked_by, 0
FROM    #nodes n
WHERE   n.blocked_by NOT IN (SELECT session_id FROM #nodes);

/* 3. Lock each victim is waiting on */
SELECT  l.request_session_id          AS session_id,
        l.resource_type,
        l.resource_database_id        AS db_id,
        l.resource_associated_entity_id AS entity_id,
        l.request_mode,
        CAST(NULL AS nvarchar(512))   AS object_name
INTO    #waitlock
FROM    sys.dm_tran_locks l
WHERE   l.request_status = 'WAIT'
  AND   l.request_session_id IN (SELECT session_id FROM #nodes WHERE blocked_by > 0);

/* 4. Resolve hobt_id / object_id to schema.table (index), per database */
DECLARE @db int, @sql nvarchar(max);
DECLARE dbs CURSOR LOCAL FAST_FORWARD FOR
    SELECT DISTINCT db_id FROM #waitlock WHERE db_id > 0;
OPEN dbs;
FETCH NEXT FROM dbs INTO @db;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY
        SET @sql = N'USE ' + QUOTENAME(DB_NAME(@db)) + N';
        UPDATE w
           SET object_name = DB_NAME() + N''.'' + OBJECT_SCHEMA_NAME(p.object_id) + N''.''
                             + OBJECT_NAME(p.object_id)
                             + ISNULL(N'' (index: '' + i.name + N'')'', N'''')
          FROM #waitlock w
          JOIN sys.partitions p ON p.hobt_id = w.entity_id
          LEFT JOIN sys.indexes i ON i.object_id = p.object_id AND i.index_id = p.index_id
         WHERE w.db_id = DB_ID() AND w.resource_type IN (''KEY'',''PAGE'',''RID'',''HOBT'');

        UPDATE w
           SET object_name = DB_NAME() + N''.'' + OBJECT_SCHEMA_NAME(CAST(w.entity_id AS int))
                             + N''.'' + OBJECT_NAME(CAST(w.entity_id AS int))
          FROM #waitlock w
         WHERE w.db_id = DB_ID() AND w.resource_type = ''OBJECT'';';
        EXEC sys.sp_executesql @sql;
    END TRY
    BEGIN CATCH
        -- database offline / no access: leave object_name NULL
    END CATCH;
    FETCH NEXT FROM dbs INTO @db;
END
CLOSE dbs; DEALLOCATE dbs;

/* 5. Walk the tree from each head blocker */
;WITH chain AS
(
    SELECT  n.session_id, n.blocked_by, 0 AS lvl, n.session_id AS head_id,
            CAST(RIGHT('000000' + CAST(n.session_id AS varchar(10)), 6) AS varchar(4000)) AS sort_path
    FROM    #nodes n
    WHERE   n.blocked_by = 0
    UNION ALL
    SELECT  n.session_id, n.blocked_by, c.lvl + 1, c.head_id,
            CAST(c.sort_path + '/' + RIGHT('000000' + CAST(n.session_id AS varchar(10)), 6) AS varchar(4000))
    FROM    #nodes n
    JOIN    chain c ON n.blocked_by = c.session_id
    WHERE   n.blocked_by > 0
)
SELECT  *, COUNT(*) OVER (PARTITION BY head_id) - 1 AS head_total_blocked
INTO    #chain
FROM    chain
OPTION  (MAXRECURSION 100);

/* 6. Final result: one row per session in every chain */
SELECT
    c.head_id,
    c.lvl                                         AS chain_level,
    REPLICATE(N'    ', c.lvl)
      + CASE WHEN c.lvl = 0 THEN N'HEAD ' ELSE N'└─ ' END
      + CAST(c.session_id AS nvarchar(10))        AS tree,
    c.session_id,
    NULLIF(c.blocked_by, 0)                       AS blocked_by,
    CASE WHEN c.lvl = 0 THEN c.head_total_blocked END AS sessions_blocked_total,
    s.status                                      AS session_status,
    r.status                                      AS request_status,
    r.wait_type,
    r.wait_time                                   AS wait_ms,
    w.request_mode                                AS wait_lock_mode,
    w.resource_type                               AS wait_resource_type,
    w.object_name                                 AS waiting_on_object,
    r.wait_resource,
    DB_NAME(COALESCE(r.database_id, s.database_id)) AS database_name,
    s.login_name,
    s.host_name,
    s.program_name,
    s.open_transaction_count,
    tx.tran_begin_time,
    DATEDIFF(SECOND, tx.tran_begin_time, SYSDATETIME()) AS tran_age_sec,
    CASE WHEN s.status = 'sleeping'
         THEN DATEDIFF(SECOND, s.last_request_end_time, SYSDATETIME()) END AS idle_sec,
    lk.locks_held,
    SUBSTRING(t.text,
              r.statement_start_offset / 2 + 1,
              (CASE r.statement_end_offset WHEN -1 THEN DATALENGTH(t.text)
                    ELSE r.statement_end_offset END - r.statement_start_offset) / 2 + 1) AS current_statement,
    ib.event_info                                 AS last_batch_text
FROM    #chain c
JOIN    sys.dm_exec_sessions s       ON s.session_id = c.session_id
LEFT JOIN sys.dm_exec_requests r     ON r.session_id = c.session_id
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) t
OUTER APPLY sys.dm_exec_input_buffer(c.session_id, NULL) ib
OUTER APPLY (SELECT TOP (1) * FROM #waitlock wl WHERE wl.session_id = c.session_id) w
OUTER APPLY (SELECT MIN(at.transaction_begin_time) AS tran_begin_time
             FROM sys.dm_tran_session_transactions st
             JOIN sys.dm_tran_active_transactions at ON at.transaction_id = st.transaction_id
             WHERE st.session_id = c.session_id) tx
OUTER APPLY (SELECT COUNT(*) AS locks_held
             FROM sys.dm_tran_locks l
             WHERE c.lvl = 0 AND l.request_session_id = c.session_id AND l.request_status = 'GRANT') lk
ORDER BY c.head_id, c.sort_path;
