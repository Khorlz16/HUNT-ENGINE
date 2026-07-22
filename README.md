# HUNT-ENGINE

## Automated Threat Detection and Incident Correlation Engine

HUNT-ENGINE is a lightweight SOC-style threat hunting platform designed to process security logs, detect suspicious activity, correlate related events, enrich alerts with risk context, and generate investigation reports.

The project simulates a Security Operations Center (SOC) workflow by transforming raw security events into actionable incidents.

---

# Project Architecture
Raw Security Logs
|
v
Normalizer
|
v
Detection Engine
|
v
Alert Pipeline
|
v
Correlation Engine
|
v
Enrichment Engine
|
v
Report Generator
|
v
Final Incident Report


---

# Features

## Log Normalization

Processes multiple security data sources:

- Authentication logs
- DNS logs
- Endpoint activity
- Firewall events
- Web activity

All events are converted into a consistent schema for analysis.

---

## Detection Engine

Detects security patterns including:

### Credential Access

- Brute force login attempts

### Command and Control

- Suspicious DNS activity
- High-frequency DNS communication

### Defense Evasion

- Suspicious file deletion activity

### Collection

- Removable media usage
- Suspicious file staging

---

# Alert Correlation

The correlation engine combines related events into higher-confidence incidents.

Example:


USB Activity
+
File Copy Activity
|
v
Possible Data Collection Incident


---

# Alert Enrichment

Each alert receives additional context:

- Risk score
- Priority level
- Security category
- Investigation recommendation

Example:


Risk Score: 80
Priority: P1
Category: Command and Control


---

# MITRE ATT&CK Mapping

The engine maps detected behaviour to MITRE ATT&CK techniques.

| Technique | Name | Tactic |
|---|---|---|
| T1070.004 | File Deletion | Defense Evasion |
| T1025 | Data from Removable Media | Collection |
| T1074 | Data Staged | Collection |

---

# Detection Output

The engine produces:


output/

- alerts.jsonl
- correlated_alerts.jsonl
- enriched_alerts.jsonl
- final_report.json

# Execution

Run the complete pipeline:

```bash
python main.py

Example output:

Normalization complete.
Events analysed: 749975

Detection complete.
Alerts generated: 9

Correlation complete.
Alerts correlated: 8

Enrichment complete.
Alerts enriched: 8

Report generation complete.
Report alerts: 8
Technologies Used
Python
JSONL log processing
Detection rule engineering
MITRE ATT&CK framework
Security event correlation
Risk-based alert enrichment
Project Purpose

This project demonstrates a simplified SOC investigation workflow:

Collect security events
Normalize data
Detect suspicious behaviour
Correlate related alerts
Prioritize incidents
Generate investigation reports


Author

Collins Ajayi

Cybersecurity Student