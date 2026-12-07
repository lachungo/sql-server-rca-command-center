<div align="center">

# Louis Achungo

### Senior SQL Server DBA · SQL Server Architect · Database Reliability Engineer

**SQL Server Performance Engineering · Azure SQL & AWS RDS · HA/DR · Observability · AI-Driven Database Automation**

[Portfolio](https://sql-it-techsolutions.com/) ·
[LinkedIn](https://www.linkedin.com/in/louis-achungo/) ·
[Email](mailto:achungolm@gmail.com)

</div>

---

## Engineering Profile

I am a **Senior SQL Server DBA and SQL Server Architect with 25 years of experience** designing, administering, optimizing, and modernizing enterprise database platforms across on-premises, Azure, AWS, and hybrid environments.

My work focuses on turning complex database operations into **reliable, observable, automated, and evidence-driven engineering systems**.

### Core Specialties

- SQL Server Architecture, Administration, and Performance Engineering
- Query Store Tuning, Plan Stability, and Parameter-Sensitivity Analysis
- Always On Availability Groups, HA/DR, and Business Continuity
- Azure SQL Database, Azure SQL Managed Instance, and AWS RDS
- Extended Events, Execution-Plan Analysis, and Root-Cause Analysis Investigation
- VLDB Index Maintenance (Rebuild & Reorg) Orchestration and Resumable Operations
- Database Observability, SRE practices, and Operational Automation
- AI-assisted database assessment and diagnostic engineering
- AI-Driven Database Automation, Diagnostic Reasoning, and Evidence-Backed Root-Cause Analysis

---

## Flagship Engineering Projects

| Project | Engineering Focus |
|---|---|
| **[Always On Command Center for SQL Server](https://github.com/lachungo/sql-server-always-on-command-center)** | AG-aware monitoring that doesn't stop at "something is wrong": failover verdicts that separate replication readiness from operational readiness, six transaction-log rules on every replica, rule-specific Diagnose → Fix → Verify runbooks, Outlook and Slack alerts with then-and-now, and **Logs and events**: Extended Events, error log, Agent log and job history from every replica on one UTC timeline. One-command lab install; tested on every push. [Article](https://lnkd.in/eeAPEDnP) |
| **[RCA Toolkit Command Center for SQL Server](https://github.com/lachungo/sql-server-rca-command-center)** | The console for the Agentic AI RCA Toolkit, built to answer "the app is slow": correlates seven domains for an incident window and returns a verdict with its reasons (root cause, contributing domains, symptoms, what started first, a ruled-out reason for every other domain, and INCONCLUSIVE when evidence is thin). Who-blocks-whom with approval-gated KILL scripts it never runs, plain-English questions per instance or per database, Query Store and deadlock graphs in the page, and 19 read-only MCP tools. |
| **[Agentic AI RCA Toolkit for SQL Server](https://github.com/lachungo/agentic-ai-rca-toolkit)** | SQL Server flight recorder correlating CPU, blocking, I/O, memory, TempDB, transaction-log, and connectivity evidence. Preserves strict lineage between an execution, its runtime parameters, matching actual execution plan, findings, and root-cause classification. |
| [Self-Healing Transactional Replication](https://github.com/lachungo/sql-server-self-healing-replication) | Self-measuring, self-healing replication framework: tracer-token latency SLO, row-level repair of 20598 and 2627/2601 judged by the publisher, silent-drift detection with a tracer-token barrier, timed chaos tests, and verdict-first reports. [Live reports](https://lachungo.github.io/sql-server-self-healing-replication/) · [Article](https://www.linkedin.com/pulse/how-i-built-self-healing-transactional-replication-sql-louis-achungo-x4ece/) |
| **[SQL Server VLDB Index Maintenance Framework](https://github.com/lachungo/sql-server-vldb-index-maintenance-framework)** | Queue-based maintenance orchestration for multi-terabyte SQL Server estates, including AG-aware execution, resumable maintenance windows, storage guardrails, observability, and recovery workflows. |
| **[Agentic AI DBA Assessment Toolkit](https://github.com/lachungo/SQL-Server-Agentic-AI-DBA-Assessment-Toolkit)** | Automated SQL Server health, security, configuration, availability, and performance assessments with technical and executive reporting. |
| **[SQL Server Observability and DBA SRE Toolkit](https://github.com/lachungo/SQL-Server-Observability-and-DBA-SRE-Toolkit)** | Enterprise monitoring, alerting, Always On observability, root-cause analysis, and operational intelligence. |
| **[SQL Server CPU Saturation RCA](https://github.com/lachungo/sql-server-cpu-saturation-rca)** | Evidence-driven CPU troubleshooting using scheduler pressure, waits, workload correlation, query activity, and performance diagnostics. |
| **[SQL Server Engineering Portfolio](https://github.com/lachungo/sql-server-portfolio)** | Central portfolio of SQL Server architecture, automation, performance engineering, observability, and cloud database projects. |

---

## Selected Engineering Impact

- Improved representative SQL Server workloads by **97.6% and 99.7%** through parameter-sensitivity analysis, plan reuse, and controlled performance validation.
- Reduced representative TempDB allocation by **96.9%** during stored-procedure optimization.
- Engineered a Query Store plan-stability approach using multi-metric comparison, last-known-good plan analysis, Automatic Plan Correction awareness, validation, rollback, and audit controls.
- Designed a SQL Server flight recorder that correlates evidence across **seven performance domains** instead of treating independent monitoring alerts as root causes.
- Built RCA Toolkit Command Center, a deterministic root-cause engine that named a live blocking chain **PRIMARY with HIGH confidence** (score **139.6**, **99.6%** of wait time), gave a ruled-out reason for **6 of 6** other domains, and stayed quiet on CPU even though it was **60.9%** of waits, because fewer than **0.01** sessions were waiting on it. Counting in-flight lock waits turned the first version's **INCONCLUSIVE** (score 40.3) on the same chain into the correct verdict.
- Built resumable, window-aware, and storage-aware maintenance orchestration for multi-terabyte SQL Server environments.
- Investigated large-scale SQL connectivity, session, workload, and replication architectures across enterprise environments.
- Built an Always On Command Center that merges Extended Events, error logs, Agent logs and job history from every replica onto **one UTC timeline** (a failover across three replicas reads in order within **2 seconds**), measures the transaction log with **six independent rules**, and closes alerts only on measured recovery: a frozen DR replica kept the HA path at **0 seconds** of data loss, and a **300,000-row** delete was restored beside production and proven with identical SHA-256 digests.
- Built self-healing transactional replication that detected, repaired and verified **4 of 4** injected faults automatically within target, held a 30-second latency SLO **99.6%** of the time, and caught silent drift with **zero false alarms**.

---

## SQL Server Flight Recorder Architecture

The Agentic AI RCA Toolkit investigates seven correlated evidence domains:

| Evidence domain | Investigation focus |
|---|---|
| CPU and scheduler pressure | Runnable workload, worker pressure, CPU-intensive executions |
| Blocking and waits | Blocker chains, wait duration, impacted sessions |
| I/O and storage latency | Read/write latency, physical activity, file pressure |
| Memory grants and spills | Grant pressure, cardinality issues, runtime spills |
| TempDB pressure | Allocation activity, spills, contention, file utilization |
| Transaction-log pressure | Log utilization, growth, reuse waits, long transactions |
| Connectivity pressure | Failed connections, latency, resets, and session evidence |

The investigation preserves the evidence chain:

> **Incident window → captured execution → runtime parameters → matching execution plan → plan findings → causal classification**

**Reasoning layer:** [RCA Toolkit Command Center](https://github.com/lachungo/sql-server-rca-command-center) reasons over this evidence: it correlates the seven domains for an incident window, explains the root cause and what was ruled out, and exposes 19 read-only MCP tools so an AI assistant can ask the same questions a DBA can. It diagnoses only: corrective actions stay with a person and change control.

---

## Technology Focus

`SQL Server 2012–2025` · `T-SQL` · `Query Store` · `Extended Events`  
`Always On Availability Groups` · `Transactional Replication` · `Azure SQL` · `AWS RDS`  
`Execution Plans` · `Performance Tuning` · `HA/DR` · `Database Reliability`  
`PowerShell` · `Python` · `MCP` · `GitHub Actions` · `AI-Driven Automation`

---

## Certifications

- Microsoft Certified: Azure Database Administrator Associate — **DP-300** (renewal in progress)
- Microsoft Certified: Azure Fundamentals — **AZ-900**
- AWS Certified Cloud Practitioner — **CLF-C02**
- Microsoft Certified IT Professional — SQL Server DBA
- Microsoft Certified Solutions Expert — SQL Server
- Microsoft Certified Solutions Associate — SQL Server
- Microsoft Certified Database Administrator — SQL Server

---

## Professional Links

- **Portfolio:** [sql-it-techsolutions.com](https://sql-it-techsolutions.com/)
- **LinkedIn:** [linkedin.com/in/louis-achungo](https://www.linkedin.com/in/louis-achungo/)
- **GitHub:** [github.com/lachungo](https://github.com/lachungo)
- **Email:** [achungolm@gmail.com](mailto:achungolm@gmail.com)

---

<div align="center">

### Monitoring shows that something happened.  
### Engineering explains what happened, why it mattered, and what evidence supports the conclusion.

</div>
