/* =====================================================================
   RCA Command Center - read-only schema check for the RCA repository
   Run in SSMS against the instance that hosts the RCA Toolkit.
   Change the USE line if your repository is DBA instead of dbamaint.
   Reads metadata only. Changes nothing.
   ===================================================================== */
USE dbamaint;
SET NOCOUNT ON;

DECLARE @need TABLE (ObjectName sysname, ColumnName sysname NULL);
INSERT @need VALUES
 (N'dbo.RCA_CaptureRun',N'CaptureRunID'),(N'dbo.RCA_CaptureRun',N'TargetDatabase'),(N'dbo.RCA_CaptureRun',N'CaptureReason'),
 (N'dbo.RCA_CaptureRun',N'StartTimeUTC'),(N'dbo.RCA_CaptureRun',N'EndTimeUTC'),(N'dbo.RCA_CaptureRun',N'CaptureStatus'),
 (N'dbo.vw_RCA_CrossDomainCauseSummary',N'PrimaryCauseDisplayName'),(N'dbo.vw_RCA_CrossDomainCauseSummary',N'PrimaryConfidence'),
 (N'dbo.vw_RCA_CrossDomainCauseSummary',N'ArbitrationStatus'),(N'dbo.vw_RCA_CrossDomainCauseSummary',N'PrimaryExecutionEvidenceID'),
 (N'dbo.vw_RCA_CrossDomainCauseSummary',N'PrimarySessionID'),
 (N'dbo.vw_RCA_FinalCauseCandidates',N'RootCauseRole'),(N'dbo.vw_RCA_FinalCauseCandidates',N'CauseCategory'),
 (N'dbo.vw_RCA_FinalCauseCandidates',N'CauseDisplayName'),(N'dbo.vw_RCA_FinalCauseCandidates',N'ImpactedExecutionEvidenceID'),
 (N'dbo.vw_RCA_FinalCauseCandidates',N'ImpactedRequestCount'),
 (N'dbo.vw_RCA_CrossDomainCauseRanking',N'ArbitrationRank'),(N'dbo.vw_RCA_CrossDomainCauseRanking',N'PriorityScore'),
 (N'dbo.RCA_ExecutionEvidence',N'ExecutionEvidenceID'),(N'dbo.RCA_ExecutionEvidence',N'SessionID'),(N'dbo.RCA_ExecutionEvidence',N'SubmittedCommand'),
 (N'dbo.RCA_ExecutionEvidence',N'CPUms'),(N'dbo.RCA_ExecutionEvidence',N'DurationMs'),(N'dbo.RCA_ExecutionEvidence',N'LogicalReads'),
 (N'dbo.RCA_PlanEvidence',N'PlanEvidenceID'),(N'dbo.RCA_PlanEvidence',N'LinkedExecutionEvidenceID'),(N'dbo.RCA_PlanEvidence',N'ActualExecutionPlanXML'),
 (N'dbo.RCA_RuntimeParameter',N'ParameterRuntimeValue'),(N'dbo.RCA_RuntimeParameter',N'ParameterCompiledValue'),
 (N'dbo.RCA_PlanFinding',N'FindingType'),(N'dbo.RCA_PlanFinding',N'RecommendedAction'),
 (N'dbo.RCA_BlockingEvidence',N'HeadBlockerSessionID'),(N'dbo.RCA_BlockingEvidence',N'VictimExecutionEvidenceID'),
 (N'dbo.RCA_CPUSchedulerEvidence',N'PeakSqlCpuPercent'),(N'dbo.RCA_MemoryPressureEvidence',N'PressureSubtype'),
 (N'dbo.usp_RCA_RenderHTMLReport',NULL);

SELECT n.ObjectName, n.ColumnName,
       Status = CASE WHEN OBJECT_ID(n.ObjectName) IS NULL THEN 'MISSING OBJECT'
                     WHEN n.ColumnName IS NOT NULL AND COL_LENGTH(n.ObjectName, n.ColumnName) IS NULL THEN 'MISSING COLUMN'
                     ELSE 'OK' END
FROM @need AS n
ORDER BY CASE WHEN OBJECT_ID(n.ObjectName) IS NULL OR (n.ColumnName IS NOT NULL AND COL_LENGTH(n.ObjectName, n.ColumnName) IS NULL) THEN 0 ELSE 1 END,
         n.ObjectName, n.ColumnName;

SELECT Repository = DB_NAME(), ServerName = @@SERVERNAME,
       Captures = (SELECT COUNT(*) FROM dbo.RCA_CaptureRun),
       AnalyzedCaptures = (SELECT COUNT(*) FROM dbo.RCA_CaptureRun WHERE CaptureStatus = 'ANALYZED'),
       LatestCapture = (SELECT MAX(CaptureRunID) FROM dbo.RCA_CaptureRun);

SELECT TOP (10) c.CaptureRunID, c.TargetDatabase, c.CaptureStatus, c.StartTimeUTC, c.EndTimeUTC,
       s.PrimaryCauseDisplayName, s.PrimaryConfidence, s.ArbitrationStatus
FROM dbo.RCA_CaptureRun AS c
LEFT JOIN dbo.vw_RCA_CrossDomainCauseSummary AS s ON s.CaptureRunID = c.CaptureRunID
ORDER BY c.CaptureRunID DESC;
