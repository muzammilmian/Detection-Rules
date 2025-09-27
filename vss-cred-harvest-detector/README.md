## Overview

This repository implements behavioral detections to find activity consistent with credential harvesting via Volume Shadow Copies and related techniques on Windows hosts. It focuses on the following behavior patterns:

- PowerShell run with execution policy bypass flags (possible staging / script execution).
    
- Use of `WMIC.exe` to create Volume Shadow Copies.
    
- Use of `vssadmin.exe` to list/delete/modify shadow copies.
    
- Correlation of the above activities tied to a common parent process to increase confidence.
    
**Note:** Detection development used **Swift** on Security Sysmon (i.e., Swift was used in the workflow that generated and/or parsed Sysmon data).

---

## What this repo contains

- **Wazuh rule(s)** (XML) tuned to detect PowerShell bypass, WMIC shadowcopy creation, and vssadmin shadow operations; a high-confidence correlation rule groups repeated operations to raise severity.
    
- **Splunk analytic search** that correlates Sysmon events (WMIC / vssadmin) and looks up related registry/target objects to determine if a shadow-based hive extraction attempt occurred.

---

## Detection logic

1. **PowerShell execution policy bypass** — flags such as `-ExecutionPolicy Bypass` or variants. Triggers a medium/high confidence alert because attackers commonly use this to execute scripts without local policy enforcement.
    
2. **WMIC shadowcopy creation** — `WMIC.exe` invoked with `shadowcopy call create Volume=` indicates creation of a Volume Shadow Copy. High-risk when combined with PowerShell bypass or other suspicious parent processes.
    
3. **vssadmin shadow operations** — `vssadmin.exe` listing/deleting/creating shadows. Frequently used in lateral movement, persistence cleanup, or for accessing Volume Shadow Copy artifacts.
    
4. **Correlation rule** — multiple related events (frequency and timeframe) grouped by `parentProcessGuid` to raise to high severity when a sequence matches (PowerShell bypass + vssadmin/WMIC actions).
    

**Intent:** Surface likely attempts to extract registry hives or other artifacts from Volume Shadow Copies (behavioral detection, not content extraction).

---

## Wazuh rules (included)

The repository contains Wazuh XML rules adapted from your submission. Key rule IDs and intent:

- `100206` — PowerShell execution policy bypass detection (level 10)
- `100207` — WMIC.exe creating Volume Shadow Copies (level 8)
- `100208` — vssadmin listing/creating/deleting shadows (level 8)
- `100209` — Correlation high-confidence rule: multiple events in `cred_harvest_base` group within timeframe (level 12)
    

> The rules include MITRE ATT&CK mapping (T1059.001, T1560.001, T1003, etc.). Use these IDs for reporting and SIEM dashboards.

**Notes for Wazuh deployment:**

- Place the rules into your `local_rules.xml` or an included rules file under `/var/ossec/etc/rules/` (or the Windows rules path used by your environment).
- Restart or reload Wazuh manager to apply changes (follow your change control process).    

---

## Splunk analytic

The repo includes a Splunk query that:

- Searches the Sysmon Operational channel for `WMIC.exe` events with `shadowcopy call create Volume` and `vssadmin.exe` events with list/delete/resizing operations.
- Correlates events by a parent key (parentProcessGuid or parentProcessId) using `transaction`.
- Joins to EventCode 13 (which indicates registry/target object creation in Sysmon) to identify whether a target object (e.g., `\Root\InventoryApplicationFile`) appears shortly after shadow copy activity.
- Produces a table of evidence fields including `_time`, `ParentProcessGuid`, `Image`, `CommandLine`, `ParentCommandLine`, `ParentImage`, and a `registry_key_added` flag indicating likely extraction.
    
**Deployment tips for Splunk:**

- Save as a scheduled search with an appropriate cron window (e.g., run every 5–15 minutes depending on event volume).
- Enable `actions` to create noteworthy events or trigger incident creation when `registry_key_added` == `yes` AND parent matches high-trust indicators.
    

---

## MITRE ATT&CK mapping

- **T1059.001** — PowerShell (command and scripting interpreter)
    
- **T1560.001** — Archive Collected Data: Volume Shadow Copy
    
- **T1003 / T1003.002** — Credential Dumping / NTDS (when correlation suggests hive extraction)
    
- **T1218** — Signed Binary Proxy Execution (WMIC / vssadmin are common system binaries abused)
    

Use these tags in dashboards and incident reports.

---

## Tuning & False Positives

Common benign sources for these detections include backup software, system management tools, and scheduled administrative maintenance. To reduce noise:

- Create allowlists for known backup product executables and their signed paths.
- Increase correlation frequency/timeframe sensitivity if you have lots of automated admin activity (e.g., set `frequency` higher or widen `timeframe`).
- Use parent process/name allowlists rather than just binary names when possible (e.g., allow `C:\Program Files\BackupCorp\backup.exe` calls that spawn `vssadmin.exe`).
