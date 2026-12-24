# SOC Investigation, Detection Engineering & APT Simulation Portfolio
**Prepared By:** Ashish Chandel  
**Submission Deadline:** January 1, 2027  
**Lab Constraint:** 8 GB RAM Windows workstation; artifact-backed analysis, rules, and specs.

---

## Repository Overview

# Cybersecurity Internship Portfolio (6-Task SOC & Detection Engineering)

**Author:** Ashish Chandel  
**Submission Deadline:** January 1, 2027  
**Environment Note:** Authored and verified on a Windows laptop with **8 GB RAM** using VS Code, PowerShell, and Python (`utmp.py`). Heavy multi-node SIEM/SOAR stacks were documented via lightweight specs, rule exports, and artifact-backed analysis rather than simultaneous live VMs.

## Repository Structure
- `01_HawkEye_Investigation/` — `stealer.pcap` network forensics, hashes, `macwinlogistics.in` exfiltration findings, evidence.
- `02_ELK_Correlation_Rules/` — `01_credential_stuffing.json`, `02_dns_tunnelling.json`, `03_powershell_exploitation.json`, MITRE ATT&CK mapping, VS Code screenshot.
- `03_HawkEye_Reports/` — Red, Blue, and Purple team reports.
- `04_HTB_Brutus/` — `auth.log` + `wtmp` (`utmp.py`), SHA-512 hash, `65.2.161.68` vs `203.101.190.9`, `01_wtmp_output.png`.
- `05_SIEM_Dashboard/` — `Report/dashboard_spec.md`, `exports/dashboard_export.ndjson`, `Screenshots/01_dashboard_layout_vscode.png`.
- `06_APT_Simulation/` — `Report/apt_simulation_report.md`, `rules/apt_sigma_rule.yml`, `rules/apt_yara_rule.yar`, `intel/iocs.json`, `Screenshots/01_apt_workspace_vscode.png`.

---

## 01_HawkEye

### Screenshots

**Screenshot 2026-12-16 222750.png**

![Screenshot 2026-12-16 222750.png](01_HawkEye/Screenshots/Screenshot%202026-12-16%20222750.png)

**Screenshot 2026-12-16 231332.png**

![Screenshot 2026-12-16 231332.png](01_HawkEye/Screenshots/Screenshot%202026-12-16%20231332.png)

**Screenshot 2026-12-17 180706.png**

![Screenshot 2026-12-17 180706.png](01_HawkEye/Screenshots/Screenshot%202026-12-17%20180706.png)

**Screenshot 2026-12-17 230421.png**

![Screenshot 2026-12-17 230421.png](01_HawkEye/Screenshots/Screenshot%202026-12-17%20230421.png)

---

## 02_ELK_Correlation_Rules

### Artifact: `02_ELK_Correlation_Rules/rules/01_credential_stuffing.json`

```json
{
    "name": "SOC - Credential Stuffing / SSH Brute Force",
    "rule_id": "soc-elk-cred-stuff-001",
    "risk_score": 75,
    "severity": "high",
    "type": "query",
    "query": "event.category:(\"authentication\" OR \"iam\") and event.outcome:(\"failure\" OR \"failed\")",
    "language": "kuery",
    "index": [
        "logs-*",
        "filebeat-*",
        "winlogbeat-*"
    ],
    "interval": "5m",
    "from": "now-6m",
    "threat": [
        {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": "TA0006",
                "name": "Credential Access"
            },
            "technique": {
                "id": "T1110",
                "name": "Brute Force",
                "subtechnique": {
                    "id": "T1110.004",
                    "name": "Credential Stuffing"
                }
            }
        }
    ],
    "notes": "Tune threshold to >= 15 failures per source.ip in 5m (or >= 5 distinct user.name values) to reduce noise."
}
```

### Artifact: `02_ELK_Correlation_Rules/rules/02_dns_tunnelling.json`

```json
{
    "name": "SOC - Suspected DNS Tunnelling",
    "rule_id": "soc-elk-dns-tunnel-002",
    "risk_score": 70,
    "severity": "high",
    "type": "query",
    "query": "dns.question.name:* and (dns.question.type:(\"TXT\" OR \"NULL\" OR \"CNAME\") or event.code:\"25000\")",
    "language": "kuery",
    "index": [
        "packetbeat-*",
        "filebeat-*",
        "zeek-*",
        "logs-*"
    ],
    "interval": "5m",
    "from": "now-6m",
    "threat": [
        {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": "TA0011",
                "name": "Command and Control"
            },
            "technique": {
                "id": "T1071",
                "name": "Application Layer Protocol",
                "subtechnique": {
                    "id": "T1071.004",
                    "name": "DNS"
                }
            }
        }
    ],
    "notes": "Pair with an Ingest/Transform script or Kibana lens to flag subdomain length > 45 chars or high query volume per etld+1."
}
```

### Artifact: `02_ELK_Correlation_Rules/rules/03_powershell_exploitation.json`

```json
{
    "name": "SOC - Suspicious PowerShell Execution",
    "rule_id": "soc-elk-ps-exploit-003",
    "risk_score": 85,
    "severity": "high",
    "type": "query",
    "query": "process.name:(\"powershell.exe\" OR \"pwsh.exe\") and process.command_line:(*-enc* OR *-EncodedCommand* OR *FromBase64String* OR *DownloadString* OR *Invoke-Expression* OR *IEX* OR *AmsiUtils*)",
    "language": "kuery",
    "index": [
        "winlogbeat-*",
        "logs-endpoint-*",
        "sysmon-*"
    ],
    "interval": "5m",
    "from": "now-6m",
    "threat": [
        {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": "TA0002",
                "name": "Execution"
            },
            "technique": {
                "id": "T1059",
                "name": "Command and Scripting Interpreter",
                "subtechnique": {
                    "id": "T1059.001",
                    "name": "PowerShell"
                }
            }
        }
    ],
    "notes": "Correlate with parent.name (e.g., winword.exe, excel.exe, mshta.exe) for higher fidelity."
}
```

### Screenshots

**Screenshot 2026-12-20 230028.png**

![Screenshot 2026-12-20 230028.png](02_ELK_Correlation_Rules/Screenshots/Screenshot%202026-12-20%20230028.png)

---

## 03_HawkEye_Reports

### Artifact: `03_HawkEye_Reports/Report/hawkeye_red_blue_purple_report.md`

﻿# Task 3: HawkEye Stealer Investigation — Red, Blue & Purple Team Reports

**Case Reference:** CyberDefenders HawkEye (`stealer.pcap`)
**Indicators Referenced:** `tkraw_Protected99.exe`, SMTP exfiltration to `macwinlogistics.in`, credential context (`roman.mcguire`)
**Note:** Drafted from prior task artifacts on an 8 GB RAM Windows workstation (exact hashes omitted where not retained in local context).

## 1. Red Team Report
- Initial delivery and execution of `tkraw_Protected99.exe`.
- Credential harvesting and outbound SMTP exfiltration toward `macwinlogistics.in`.

## 2. Blue Team Report
- Wireshark triage, containment of affected host, blocking outbound SMTP to `macwinlogistics.in`, and credential resets.

## 3. Purple Team Report
- Egress filtering gaps, need for Sysmon/EDR process logging, and aligning YARA/Sigma rules with SIEM alerts.

### Screenshots

**Screenshot 2026-12-16 231332.png**

![Screenshot 2026-12-16 231332.png](03_HawkEye_Reports/Screenshots/Screenshot%202026-12-16%20231332.png)

**Screenshot 2026-12-17 180706.png**

![Screenshot 2026-12-17 180706.png](03_HawkEye_Reports/Screenshots/Screenshot%202026-12-17%20180706.png)

---

## 04_HTB_Brutus

### Artifact: `04_HTB_Brutus/Working_Files/Brutus/02_ELK_Correlation_Rules/01_credential_stuffing.json`

```json
{
  "name": "SOC - Credential Stuffing / SSH Brute Force",
  "rule_id": "soc-elk-cred-stuff-001",
  "risk_score": 75,
  "severity": "high",
  "type": "query",
  "query": "event.category:(\"authentication\" OR \"iam\") and event.outcome:(\"failure\" OR \"failed\")",
  "language": "kuery",
  "index": ["logs-*", "filebeat-*", "winlogbeat-*"],
  "interval": "5m",
  "from": "now-6m",
  "threat": [
    {
      "framework": "MITRE ATT&CK",
      "tactic": { "id": "TA0006", "name": "Credential Access" },
      "technique": { "id": "T1110", "name": "Brute Force", "subtechnique": { "id": "T1110.004", "name": "Credential Stuffing" } }
    }
  ],
  "notes": "Tune threshold to >= 15 failures per source.ip in 5m (or >= 5 distinct user.name values) to reduce noise."
}
```

### Artifact: `04_HTB_Brutus/Working_Files/Brutus/auth.log`

*(Trimmed to key SSH brute-force, privilege escalation, and session events for PDF readability; full raw log remains in 04_HTB_Brutus/Working_Files/Brutus/auth.log.)*

```log
Mar  6 06:19:54 ip-172-31-35-28 sshd[1465]: Accepted password for root from 203.101.190.9 port 42825 ssh2
Mar  6 06:19:54 ip-172-31-35-28 sshd[1465]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)
Mar  6 06:19:54 ip-172-31-35-28 systemd: pam_unix(systemd-user:session): session opened for user root(uid=0) by (uid=0)
Mar  6 06:25:01 ip-172-31-35-28 CRON[2218]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
Mar  6 06:25:01 ip-172-31-35-28 CRON[2219]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
Mar  6 06:31:33 ip-172-31-35-28 sshd[2327]: Failed password for invalid user admin from 65.2.161.68 port 46392 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2331]: Failed password for invalid user admin from 65.2.161.68 port 46436 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2332]: Failed password for invalid user admin from 65.2.161.68 port 46444 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2335]: Failed password for invalid user admin from 65.2.161.68 port 46460 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2337]: Failed password for invalid user admin from 65.2.161.68 port 46498 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2334]: Failed password for invalid user admin from 65.2.161.68 port 46454 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2338]: Failed password for backup from 65.2.161.68 port 46512 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2336]: Failed password for backup from 65.2.161.68 port 46468 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2330]: Failed password for invalid user admin from 65.2.161.68 port 46422 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2328]: Failed password for invalid user admin from 65.2.161.68 port 46390 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2329]: Failed password for invalid user admin from 65.2.161.68 port 46414 ssh2
Mar  6 06:31:33 ip-172-31-35-28 sshd[2333]: Failed password for invalid user admin from 65.2.161.68 port 46452 ssh2
Mar  6 06:31:34 ip-172-31-35-28 sshd[2352]: Failed password for backup from 65.2.161.68 port 46568 ssh2
Mar  6 06:31:34 ip-172-31-35-28 sshd[2351]: Failed password for backup from 65.2.161.68 port 46538 ssh2
Mar  6 06:31:34 ip-172-31-35-28 sshd[2355]: Failed password for backup from 65.2.161.68 port 46576 ssh2
Mar  6 06:31:34 ip-172-31-35-28 sshd[2357]: Failed password for backup from 65.2.161.68 port 46582 ssh2
Mar  6 06:31:36 ip-172-31-35-28 sshd[2357]: Failed password for backup from 65.2.161.68 port 46582 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2359]: Failed password for invalid user server_adm from 65.2.161.68 port 46596 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2361]: Failed password for invalid user server_adm from 65.2.161.68 port 46614 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2368]: Failed password for invalid user server_adm from 65.2.161.68 port 46676 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2369]: Failed password for invalid user server_adm from 65.2.161.68 port 46682 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2365]: Failed password for invalid user server_adm from 65.2.161.68 port 46644 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2366]: Failed password for invalid user server_adm from 65.2.161.68 port 46648 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2364]: Failed password for invalid user server_adm from 65.2.161.68 port 46632 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2367]: Failed password for invalid user server_adm from 65.2.161.68 port 46664 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2363]: Failed password for invalid user server_adm from 65.2.161.68 port 46620 ssh2
Mar  6 06:31:37 ip-172-31-35-28 sshd[2377]: Failed password for invalid user server_adm from 65.2.161.68 port 46684 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2379]: Failed password for invalid user server_adm from 65.2.161.68 port 46698 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2380]: Failed password for invalid user server_adm from 65.2.161.68 port 46710 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2383]: Failed password for invalid user svc_account from 65.2.161.68 port 46722 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2384]: Failed password for invalid user svc_account from 65.2.161.68 port 46732 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2387]: Failed password for invalid user svc_account from 65.2.161.68 port 46742 ssh2
Mar  6 06:31:38 ip-172-31-35-28 sshd[2389]: Failed password for invalid user svc_account from 65.2.161.68 port 46744 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2391]: Failed password for invalid user svc_account from 65.2.161.68 port 46750 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2393]: Failed password for invalid user svc_account from 65.2.161.68 port 46774 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2394]: Failed password for invalid user svc_account from 65.2.161.68 port 46786 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2397]: Failed password for invalid user svc_account from 65.2.161.68 port 46814 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2398]: Failed password for invalid user svc_account from 65.2.161.68 port 46840 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2396]: Failed password for invalid user svc_account from 65.2.161.68 port 46800 ssh2
Mar  6 06:31:39 ip-172-31-35-28 sshd[2400]: Failed password for invalid user svc_account from 65.2.161.68 port 46854 ssh2
```
### Screenshots

**04_HTB_BrutusScreenshots01_wtmp_output.png.png**

![04_HTB_BrutusScreenshots01_wtmp_output.png.png](04_HTB_Brutus/Screenshots/04_HTB_BrutusScreenshots01_wtmp_output.png.png)

---

## 05_SIEM_Dashboard

### Artifact: `05_SIEM_Dashboard/exports/dashboard_export.ndjson`

```json
{"dashboard_id":"soc-siem-dash-005","title":"SOC Threat Monitoring Dashboard","linked_rules":["soc-elk-cred-stuff-001","soc-elk-dns-tunnel-002","soc-elk-ps-exploit-003"],"indices":["logs-*","filebeat-*","winlogbeat-*","packetbeat-*","zeek-*","sysmon-*"],"status":"draft_spec_ready"}
```

### Artifact: `05_SIEM_Dashboard/Report/dashboard_spec.md`

# Task 5: Custom SIEM Dashboard Specification

## Linked Rules (Task 2)
- `soc-elk-cred-stuff-001` (MITRE `T1110.004` - Credential Stuffing)
- `soc-elk-dns-tunnel-002` (MITRE `T1071.004` - DNS Tunnelling)
- `soc-elk-ps-exploit-003` (MITRE `T1059.001` - PowerShell Exploitation)

## Dashboard Panels
1. **Failed Auth & Top Source IPs (Bar/Metric):** Auth failures by `source.ip` (referencing SSH brute-force patterns like `65.2.161.68` from Task 4).
2. **DNS Query Types & Volume (Area/Line):** `TXT`, `NULL`, and `CNAME` spikes or long subdomains.
3. **PowerShell Exploitation Hits (Counter/Table):** `powershell.exe` / `pwsh.exe` with `-enc`, `FromBase64String`, `DownloadString`, `IEX`, or `AmsiUtils`.
4. **MITRE ATT&CK & Severity Breakdown (Donut/Bar):** High vs. medium alerts by technique ID.
5. **Recent High-Risk Alerts Feed (Table):** `@timestamp`, `host.name`, `user.name`, `source.ip`, `rule.name`.

## Indices & Window
- Indices: `logs-*`, `filebeat-*`, `winlogbeat-*`, `packetbeat-*`, `zeek-*`, `sysmon-*`
- Default window: `now-6m` (interval `5m`)

### Screenshots

**Screenshot 2026-12-23 213736.png**

![Screenshot 2026-12-23 213736.png](05_SIEM_Dashboard/Screenshots/Screenshot%202026-12-23%20213736.png)

---

## 06_APT_Simulation

### Artifact: `06_APT_Simulation/intel/iocs.json`

```json
{
  "campaign": "apt_simulation_lab",
  "indicators": [
    { "type": "ip", "value": "65.2.161.68", "context": "brutus_ssh_activity" },
    { "type": "user", "value": "cyberjunkie", "context": "persistence_review" },
    { "type": "domain", "value": "macwinlogistics.in", "context": "hawkeye_exfil_reference" }
  ],
  "tactics": ["Initial Access", "Execution", "Persistence"]
}
```

### Artifact: `06_APT_Simulation/Report/apt_simulation_report.md`

# Task 6: Multi-Stage APT Simulation (Defensive Overview)

## Phase 1: Attack Lifecycle (High-Level)
- Initial Access & Execution (phishing/scripted activity)
- Persistence & Privilege Escalation (scheduled tasks, unauthorized account/sudo changes)
- Lateral Movement & Exfiltration (remote execution, covert channels)

## Phase 2: Detection & Investigation
- Correlate authentication logs, session records, and network telemetry.
- Link prior lab findings (`65.2.161.68` SSH activity, `cyberjunkie` account, `macwinlogistics.in` exfiltration context) for timeline validation.

## Phase 3: Threat Intel & Mitigation
- Track defensive indicators in `intel/iocs.json`.
- Pair SIEM correlation with Sigma (`rules/apt_sigma_rule.yml`) and YARA (`rules/apt_yara_rule.yar`).
- Remediation: enforce MFA/SSH keys, restrict administrative privileges, monitor outbound channels.

### Artifact: `06_APT_Simulation/rules/apt_sigma_rule.yml`

```yaml
title: Suspicious Script Execution and Privilege Activity
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
    CommandLine|contains:
      - '-enc'
      - 'FromBase64String'
      - 'DownloadString'
  condition: selection
level: high
```

### Artifact: `06_APT_Simulation/rules/apt_yara_rule.yar`

```yara
rule Suspicious_Staging_Script_Marker
{
    meta:
        description = "Defensive placeholder rule for staging script review"
        scope = "triage"
    strings:
        $s1 = "FromBase64String" ascii
        $s2 = "Invoke-Expression" ascii
    condition:
        any of them
}
```

### Screenshots

**Screenshot 2026-12-23 213302.png**

![Screenshot 2026-12-23 213302.png](06_APT_Simulation/Screenshots/Screenshot%202026-12-23%20213302.png)

---
