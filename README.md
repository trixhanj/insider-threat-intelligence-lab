# Insider Threat Intelligence & Investigation Lab

An independent security intelligence project that transforms synthetic corporate activity logs into prioritized alerts, an executive dashboard, and actionable investigation records. The lab demonstrates the full analytical workflow from detection to case disposition.

**Technology:** Excel · SQLite · SQL · Tableau · SharePoint · Power Automate  
**Analysis period:** December 1–28, 2026  
**Scope:** Synthetic data and simulated security investigations

## Executive Dashboard

![Insider Threat Intelligence Dashboard](03%20-%20Tableau%20Dashboard/Executive_Dashboard.png)

## Results at a glance

| Metric | Result |
| --- | ---: |
| Employees represented | 250 |
| Security events analyzed | 5,000 |
| Flagged events | 179 |
| Alert rate | 3.58% |
| High-risk alerts | 49 |
| Medium-risk alerts | 130 |
| Pending alerts transferred to the investigation tracker | 177 |
| Investigations documented | 2 |

The original dataset contained 179 flagged events. Two were already marked open, leaving 177 pending alerts for automated intake. The source and destination SharePoint lists were reconciled at 177 records. Following two demonstration investigations, the tracker contained **175 pending review, 1 escalated, and 1 closed**.

## Architecture

```mermaid
flowchart TD
    A[Excel employee and activity data] --> B[SQLite risk analysis]
    B --> C[SecurityEventAnalysis view]
    C --> D[CSV export]
    D --> E[Tableau dashboard]
    C --> F[PendingAlerts view]
    F --> G[CSV export]
    G --> H[SharePoint Security Alert Queue]
    H --> I[Power Automate manual intake]
    I --> J{Event ID already in tracker?}
    J -->|No| K[Create pending investigation]
    J -->|Yes| L[Skip existing record]
    K --> M[SharePoint Investigation Tracker]
    M --> N[SQL evidence review and case disposition]
    E --> O[Executive intelligence report]
    N --> O
```

## 1. Data preparation and detection

Excel provided the synthetic employee and activity data. SQLite was used to combine employee context with event attributes, classify risk, and create reusable analysis views.

The dataset includes employee ID, department, job role, access authorization, timestamp, activity type, data classification, files affected, access result, and after-hours activity.

| Risk | Lab detection logic | Events | Share |
| --- | --- | ---: | ---: |
| High | Allowed bulk download of restricted files (50 or more) | 49 | 0.98% |
| Medium | Denied access attempt | 130 | 2.60% |
| Low | No predefined high- or medium-risk trigger | 4,821 | 96.42% |

Two SQLite views support the analysis:

- `SecurityEventAnalysis` — enriched event records with risk classifications and alert context.
- `PendingAlerts` — the pending alert subset used for case intake.

These classifications are rule-based screening signals. They are not validated production thresholds or proof of an insider threat.

## 2. Executive dashboard

The Tableau dashboard presents six key indicators alongside a daily alert timeline, department-level alert breakdown, risk distribution, after-hours activity, and investigation status.

Key observations from the original analysis snapshot:

- Engineering accounted for 25 of the 49 high-risk alerts.
- Operations and Finance recorded 44 and 43 total alerts, respectively.
- All 49 high-risk alerts occurred after hours, a pattern built into the synthetic dataset.

The dashboard uses exported SQLite results. It is a static analysis snapshot, not a live feed from SharePoint.

## 3. Security alert intake automation

Two SharePoint lists separate alert intake from case management:

- **Security Alert Queue:** 177 pending alerts imported from the SQLite export.
- **Investigation Tracker:** investigation records with event IDs, risk levels, alert reasons, status, analyst assignment, and investigation notes.

A manually triggered Power Automate cloud flow retrieves the queue and iterates over its records. For each alert, the flow searches the tracker for a matching Event ID using an OData filter. It creates a new case with status **Pending Review** only when the search returns no existing records. Otherwise, the flow skips creation.

The Event ID is represented by the SharePoint Title field. The tracker also uses unique-value enforcement to guard against duplicate Event IDs. A single-record test was followed by a successful bulk run, after which both lists contained 177 records.

Filtered tracker views support high-priority triage, pending review, open or escalated investigations, and closed cases.

## 4. Investigation case studies

### Case EVT-246 — High-risk restricted file download

**Disposition: Escalated**

A system administrator (EMP-209) with Restricted access downloaded 146 restricted files in an allowed event at 10:06 p.m. on December 5.

| Evidence | SQL finding |
| --- | --- |
| Employee activity | 20 events: 19 low-risk, 1 high-risk |
| Average files affected in low-risk events | 13.05 |
| Maximum files affected in low-risk events | 24 |
| Comparable peer activity | 12 allowed restricted downloads by 11 other system administrators |
| Peer events involving at least 146 files | 7 of 12 |
| Average files in comparable after-hours peer downloads | 169.82 |

The event exceeded the employee's observed lower-risk activity, but the file count was within the range of the small peer comparison sample. The comparison was retrospective and included activity throughout the monitoring period.

**Decision:** Escalate for validation of business purpose and download destination. The available activity data does not establish malicious intent or confirm exfiltration.

### Case EVT-023 — Medium-risk denied access attempt

**Disposition: Closed**

An IT support analyst (EMP-180) with Internal access authorization attempted to access a restricted file on December 4. The request was denied.

SQL review identified 20 activity records: 17 low-risk allowed events and three medium-risk denied events. The three denied restricted-file access attempts occurred during normal working hours on December 4, 15, and 27.

**Decision:** Close the individual EVT-023 alert because access was blocked and no successful restricted-file access was established for that event. The other two denied attempts remain separate alerts for review. This disposition does not establish that the repeated activity was benign.

## 5. Executive intelligence report

The one-page report consolidates alert metrics, workflow execution, the two case outcomes, and recommendations:

- Prioritize the remaining high-risk alerts and validate business purpose, maintenance tickets, and download destinations.
- Correlate repeated denied requests and verify legitimate access requirements.
- Refine detection rules using validated role-specific baselines and additional evidence.

## Project components

| Area | Deliverables |
| --- | --- |
| Dataset | Synthetic Excel workbook and analysis CSV exports |
| SQL | SQLite working database and read-only investigation queries |
| Tableau | Executive intelligence dashboard and visual evidence |
| Power Automate | Alert intake workflow design and execution evidence |
| SharePoint | Case management views and documented investigation outcomes |
| Executive report | One-page summary of findings and recommendations |

## Reproducing the analysis

The SQL investigation script consolidates the validation, employee history, peer comparison, and denied-access queries used in the lab. It assumes the existing `SecurityEventAnalysis` and `PendingAlerts` views.

1. Open the SQLite working database in DB Browser for SQLite.
2. Execute the SELECT statements in `Investigation_Analysis.sql` individually.
3. Compare the returned counts and case findings with the results above.
4. Use the analysis CSV to reproduce the Tableau visualizations.
5. Recreate the described intake flow in an authorized SharePoint environment, mapping source alert fields to the tracker. Test a single alert before running the full intake batch.

SharePoint case dispositions are separate from the original SQLite and Tableau snapshots; the lab does not implement live synchronization.

## Skills demonstrated

- Security event analysis and rule-based risk detection
- SQL aggregation, filtering, and comparative investigation
- Alert triage and evidence-based case documentation
- Workflow automation and duplicate-prevention logic
- Dashboard development and executive reporting

## Data privacy & ethics

All employee and security event records analyzed in this project are synthetic. The project demonstrates a simulated investigative workflow rather than a production security deployment. Risk classifications support prioritization and human review; they do not establish employee misconduct.

The synthetic dataset, limited retrospective peer sample, and absence of business-purpose and destination evidence restrict the conclusions that can be drawn. The lab documents two case decisions, not the resolution of the entire alert queue.
