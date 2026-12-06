/* =====================================================================
   RCA Command Center - multi-domain incident lab: setup   (LAB ONLY)
   SQL-IT-Tech Solutions | Louis Achungo

   Adds to BlockingLab (created by 01_setup_blockinglab.sql):
     dbo.OrdersBig  ~1,000,000 rows with heavy data skew
                    (CUST-00001 owns ~40% of the rows; everyone else a handful)
     dbo.usp_CustomerOrderHistory  parameter-sensitive procedure
   Safe to re-run: drops and rebuilds only these two lab objects.
   Takes ~30-90 seconds and ~150 MB.
   ===================================================================== */
USE BlockingLab;
SET NOCOUNT ON;
IF DB_NAME() <> N'BlockingLab' THROW 50001, 'Run this only in BlockingLab.', 1;

DROP PROCEDURE IF EXISTS dbo.usp_CustomerOrderHistory;
DROP TABLE IF EXISTS dbo.OrdersBig;

CREATE TABLE dbo.OrdersBig
(
    OrderID     int IDENTITY(1,1) NOT NULL CONSTRAINT PK_OrdersBig PRIMARY KEY,
    CustomerRef varchar(20)   NOT NULL,
    Amount      decimal(12,2) NOT NULL,
    Status      varchar(20)   NOT NULL,
    CreatedAt   datetime2(0)  NOT NULL,
    Notes       char(100)     NOT NULL
);

;WITH n AS (
    SELECT TOP (1000000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i
    FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c
)
INSERT dbo.OrdersBig WITH (TABLOCK) (CustomerRef, Amount, Status, CreatedAt, Notes)
SELECT CASE WHEN i % 5 IN (0, 1) THEN 'CUST-00001'                       -- 40% of rows: the "whale" customer
            ELSE 'CUST-' + RIGHT('00000' + CAST(2 + i % 50000 AS varchar(10)), 5) END,
       CAST(i % 900 + 10 AS decimal(12,2)),
       CASE i % 3 WHEN 0 THEN 'NEW' WHEN 1 THEN 'SHIPPED' ELSE 'BILLED' END,
       DATEADD(MINUTE, -(i % 525600), CAST('2026-12-01' AS datetime2(0))),
       'lab'
FROM n;

CREATE INDEX IX_OrdersBig_CustomerRef ON dbo.OrdersBig (CustomerRef);
UPDATE STATISTICS dbo.OrdersBig WITH FULLSCAN;
GO

/* Parameter-sensitive: compiled for a small customer it seeks + key-looks-up a
   handful of rows; reused for CUST-00001 it does ~400,000 key lookups and its
   sort is granted memory for ~20 rows (spill). */
CREATE PROCEDURE dbo.usp_CustomerOrderHistory
    @CustomerRef varchar(20),
    @Since       datetime2(0)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT o.OrderID, o.Amount, o.Status, o.CreatedAt, o.Notes
    FROM dbo.OrdersBig AS o
    WHERE o.CustomerRef = @CustomerRef
      AND o.CreatedAt >= @Since
    ORDER BY o.CreatedAt DESC;
END
GO

SELECT Rows = COUNT(*), WhaleRows = SUM(CASE WHEN CustomerRef = 'CUST-00001' THEN 1 ELSE 0 END),
       Result = N'Incident lab ready'
FROM dbo.OrdersBig;
