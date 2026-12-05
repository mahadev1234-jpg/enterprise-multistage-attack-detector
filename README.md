 enterprise-multistage-attack-detector
Real-Time Multi-Stage Enterprise Attack  Detection &amp; UEBA Engine in Python
🛡️ Enterprise Multi-Stage Attack Detection & UEBA Engine

A stateful, real-time behavioral threat detection engine built in Python that correlates multi-stage insider and advanced persistent threat (APT) kill chains across authentication, privilege, file-system, USB, and network telemetry.

 🎯 Problem Statement
Traditional rule-based SIEM alerts often evaluate isolated events (e.g., a single failed login or single file download), generating alert fatigue while missing slow, multi-stage attacks. This engine tracks per-user behavioral state within sliding 30-minute time windows to detect complete attack progression.

 📂 Repository Structure
- core detection logic.py — Standalone stateful threat-correlation engine written from scratch in Python. Parses raw security telemetry, tracks per-entity behavioral thresholds, and evaluates sliding 30-minute attack windows.
- Enterprise multistage attack detector.py — Full-stack prototype integrating the core detection engine with a real-time web SOC monitoring dashboard (WATCH / SUSPICIOUS / THREAT risk states, live event stream, and throughput telemetry).
- How the event correlation works.png — Snapshot of the multi-condition behavioral correlation rule in Python.
- multistage-attack-detector-demo.mp4.mp4 — Live demo recording showing real-time event streaming and kill-chain escalation.

 🔍 Detection Logic & Kill-Chain Stages
The core correlation engine evaluates per-entity telemetry across five behavioral stages:

1. Initial Access & Recon (MITRE T1110 / T1078): >= 2 failed logins followed by successful authentication across >= 3 distinct source IPs.
2. Privilege Escalation (MITRE T1068): Elevation to PRIVILEGE ADMIN within the active session window.
3. Network & Lateral Activity (MITRE T1021): >= 1 anomalous network connection post-escalation.
4. Collection & Staging (MITRE T1005): >= 3 sensitive file downloads across >= 3 distinct sensitive files within a 30-minute window.
5. Exfiltration (MITRE T1048 / T1052): >= 2 USB copy events (>= 60 MB total) and >= 3 external transfers (>= 100 MB total) within a 30-minute window.

When all stages correlate for a single user, the engine triggers an Enterprise-Level Threat Alert.

- How Event Correlation Works
- ![How Event Correlation Works](How%20the%20event%20correlation%20works.png)


- LIVE DASHBOARD
- <img width="1452" height="672" alt="Threat Monitor" src="https://github.com/user-attachments/assets/51216ea4-0d47-4b5c-84cc-44dc9c3a1a38" />


🏗️ Architecture & Credits
- Core Detection & Time-Window Correlation Engine: Designed and implemented from scratch in Python using stateful dictionaries, unique entity sets, and sliding 30-minute timestamp deltas.
- SOC Visualization Dashboard & Streaming UI: Prototyped with AI assistance (Claude) to visualize live telemetry (Events/sec, WATCH / SUSPICIOUS / THREAT risk states, and real-time event filtering).

## 🚀 Planned Enhancements (v2)
- Replace HH:MM minute conversion with full ISO-8601 datetime / epoch timestamps to handle cross-midnight attacks cleanly.
- Add Syslog / JSON ingestion adapters and automated MITRE ATT&CK JSON alert export.
