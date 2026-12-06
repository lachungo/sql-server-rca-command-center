/* =====================================================================
   OPTIONAL - least-privilege reader for the RCA Command Center
   Use this when the dashboard should not connect with your own admin login.
   Grants read access to the RCA repository plus EXECUTE on the
   presentation-only renderer. Nothing else.
   Change the password and the repository name before running.
   ===================================================================== */
USE master;
IF SUSER_ID(N'rca_reader') IS NULL
    CREATE LOGIN rca_reader WITH PASSWORD = N'Change_Me_Str0ng!', CHECK_POLICY = ON;
GO
USE dbamaint;
IF USER_ID(N'rca_reader') IS NULL
    CREATE USER rca_reader FOR LOGIN rca_reader;
ALTER ROLE db_datareader ADD MEMBER rca_reader;
GRANT EXECUTE ON OBJECT::dbo.usp_RCA_RenderHTMLReport TO rca_reader;
GO
/* .env:  RCA_SQL_AUTH=sql   RCA_SQL_USER=rca_reader   RCA_SQL_PASSWORD=<the password above> */
