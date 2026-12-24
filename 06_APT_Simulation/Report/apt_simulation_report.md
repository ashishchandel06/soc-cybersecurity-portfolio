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
