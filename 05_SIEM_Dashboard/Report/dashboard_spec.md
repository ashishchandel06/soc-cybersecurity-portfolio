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
