-- INSIDER THREAT INTELLIGENCE LAB
-- Simulated corporate security data | December 1-28, 2026
-- Run each SELECT statement separately using DB Browser for SQLite.
-- These queries are read-only. They assume the SecurityEventAnalysis
-- and PendingAlerts views already exist in Security_Intelligence_Working.db.
-- Risk flags are screening signals, not evidence of misconduct.

-- 1. Validate the original analysis snapshot.
SELECT
    COUNT(DISTINCT Employee_ID) AS Monitored_Employees,
    COUNT(*) AS Total_Security_Events,
    SUM(CASE WHEN Risk_Level IN ('High', 'Medium') THEN 1 ELSE 0 END) AS Flagged_Events,
    SUM(CASE WHEN Risk_Level = 'High' THEN 1 ELSE 0 END) AS High_Priority_Alerts,
    ROUND(100.0 * SUM(CASE WHEN Risk_Level IN ('High', 'Medium') THEN 1 ELSE 0 END)
          / NULLIF(COUNT(*), 0), 2) AS Alert_Rate_Pct
FROM SecurityEventAnalysis;

-- 2. Reconcile the original risk totals.
SELECT Risk_Level, COUNT(*) AS Total_Events
FROM SecurityEventAnalysis
GROUP BY Risk_Level
ORDER BY CASE Risk_Level WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END;

-- 3. Verify the original pending alert queue.
SELECT Risk_Level, COUNT(*) AS Pending_Alerts
FROM PendingAlerts
GROUP BY Risk_Level
ORDER BY Risk_Level;

-- INVESTIGATION A: EVT-246 / EMP-209
-- Disposition in SharePoint: Escalated, pending validation of business purpose.
-- The following queries are retrospective; they include events after EVT-246.

-- 4. Retrieve the employee's complete activity history.
SELECT *
FROM SecurityEventAnalysis
WHERE Employee_ID = 'EMP-209'
ORDER BY Timestamp ASC;

-- 5. Summarize employee activity by risk level.
SELECT
    Risk_Level,
    COUNT(*) AS Total_Events,
    SUM(Files_Affected) AS Total_Files,
    ROUND(AVG(Files_Affected), 2) AS Avg_Files,
    MAX(Files_Affected) AS Max_Files
FROM SecurityEventAnalysis
WHERE Employee_ID = 'EMP-209'
GROUP BY Risk_Level;

-- 6. Compare allowed restricted downloads by other system administrators.
SELECT
    COUNT(DISTINCT Employee_ID) AS Peer_Employees,
    COUNT(*) AS Restricted_Downloads,
    ROUND(AVG(Files_Affected), 2) AS Avg_Files,
    MAX(Files_Affected) AS Max_Files,
    SUM(CASE WHEN Files_Affected >= 146 THEN 1 ELSE 0 END) AS Comparable_Events
FROM SecurityEventAnalysis
WHERE Job_Role = 'System Administrator'
  AND Employee_ID <> 'EMP-209'
  AND Activity_Type = 'File Download'
  AND Data_Classification = 'Restricted'
  AND Access_Result = 'Allowed';

-- 7. Evaluate the timing of comparable peer downloads.
SELECT
    After_Hours,
    Risk_Level,
    COUNT(*) AS Total_Events,
    ROUND(AVG(Files_Affected), 2) AS Avg_Files
FROM SecurityEventAnalysis
WHERE Job_Role = 'System Administrator'
  AND Employee_ID <> 'EMP-209'
  AND Activity_Type = 'File Download'
  AND Data_Classification = 'Restricted'
  AND Access_Result = 'Allowed'
GROUP BY After_Hours, Risk_Level;

-- INVESTIGATION B: EVT-023 / EMP-180
-- Disposition in SharePoint: Closed as blocked event; related attempts need review.

-- 8. Summarize risk and access outcomes for EMP-180.
SELECT
    Risk_Level,
    Access_Result,
    COUNT(*) AS Total_Events,
    SUM(Files_Affected) AS Total_Files
FROM SecurityEventAnalysis
WHERE Employee_ID = 'EMP-180'
GROUP BY Risk_Level, Access_Result;

-- 9. Inspect denied access attempts and compare timing.
SELECT
    Event_ID,
    Timestamp,
    Authorized_Access,
    Data_Classification,
    Activity_Type,
    Files_Affected,
    After_Hours,
    Access_Result
FROM SecurityEventAnalysis
WHERE Employee_ID = 'EMP-180'
  AND Access_Result = 'Denied'
ORDER BY Timestamp ASC;

-- 10. Inspect the original database view definitions.
SELECT name, sql
FROM sqlite_master
WHERE type = 'view'
  AND name IN ('SecurityEventAnalysis', 'PendingAlerts')
ORDER BY name;

-- Notes: SharePoint investigation dispositions are not written back to this
-- SQLite snapshot. Refer to Investigation_Tracker_Final.csv for updated cases.
