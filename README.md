# SentinelOps — SOC Monitoring Platform (Splunk + Sysmon)

A home-lab Security Operations Center (SOC) that detects, alerts on, and investigates Windows attacks using **Sysmon** for endpoint telemetry and **Splunk Enterprise** as the SIEM.

## Overview

SentinelOps simulates a real SOC workflow: collect endpoint logs, build detection rules, simulate an attack from Kali Linux, detect it in Splunk, fire automated alerts, and investigate the incident to extract Indicators of Compromise (IOCs).

## Architecture

```
Kali Linux (Attacker)
        |  attack traffic (host-only network)
        v
Windows 11 Host (Target)
   - Sysmon
   - Windows Event Logs
        |  Event Log input (index=main)
        v
Splunk Enterprise (SIEM)
   - Indexing / Search / Detection
   - Dashboards + Alerts
        |
        v
   SOC Analyst
```

See `screenshots/architecture.png`.

## Tech Stack

- Windows 11, Kali Linux, VirtualBox (host-only network)
- Sysmon, Splunk Enterprise 10.4
- SPL (Splunk Processing Language), PowerShell, Nmap

## What It Does

- Monitors process, network, DNS, registry, and file activity (Sysmon Event IDs 1, 3, 11, 13, 22)
- Detects suspicious PowerShell (encoded / hidden / IEX), recon commands, and registry persistence
- Four SOC dashboards, including a colour-coded Threat Monitoring view
- Automated scheduled alert that fires on suspicious activity
- Full incident investigation: attack timeline, threat hunting, IOC extraction

## Attack Simulation

Reconnaissance from Kali (Nmap host discovery, port scan, version detection, aggressive scan) followed by post-compromise activity on the Windows host (encoded PowerShell, IEX download cradle, chained recon). All actions were detected end-to-end. See `screenshots/`.

## Key Detection (SPL)

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventID=1
  (Image="*powershell.exe" OR Image="*pwsh.exe")
| search CommandLine="*-enc*" OR CommandLine="*IEX*" OR CommandLine="*-w hidden*"
         OR CommandLine="*-nop*" OR CommandLine="*bypass*"
| table _time User Image CommandLine ParentImage
| sort -_time
```

Full detection rules are in `detections/detection_rules.md`.

## Repository Structure

```
SentinelOps/
├── README.md
├── screenshots/            # dashboard + detection evidence
├── dashboards/             # 4 Splunk Classic dashboard XML files
├── detections/             # SPL detection rules
└── SentinelOps_SOC_Project_Report.pdf
```

## Key Lesson Learned

During the build, log ingestion silently stopped because the Sysmon input in Splunk was disabled in configuration (`disabled = 1`). This was diagnosed by tracing the data pipeline from Sysmon on Windows to the Splunk index, and resolved by re-enabling the input with `disabled = 0` and `current_only = 0` to backfill — valuable hands-on SIEM troubleshooting.

## Skills Demonstrated

SIEM deployment · Log analysis · Threat detection · SOC dashboards · Alerting · Incident investigation · MITRE ATT&CK mapping

## MITRE ATT&CK Coverage

- T1059.001 — PowerShell
- T1027 — Obfuscated/Encoded Commands
- T1033 — System Owner/User Discovery (whoami)
- T1016 — System Network Configuration Discovery (ipconfig)

## Author

Nimesh
