# Task 3: HawkEye Stealer Investigation — Red, Blue & Purple Team Reports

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
