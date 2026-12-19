---
name: suspicious-execution
description: Playbook for hunting living-off-the-land binaries, encoded scripts, and anomalous process lineage.
triggers:
  - powershell
  - lolbin
  - suspicious process
  - command line
  - execution
pipelines:
  - ingest_and_triage
allowed_tools:
  - hunt__suspicious_process_activity
  - hunt__timeline_overview
---
# Suspicious Execution Investigation Playbook

1. Run `suspicious_process_activity` to surface high-signal execution tools (`powershell`, `pwsh`, `cmd.exe`, `wmic`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `curl`, `wget`, `bash`, `python`).
2. Inspect parent-child process lineage in the SQLite entity graph (`process_spawned` edges) and verify exact `event_id` citations.
3. Check for encoded or obfuscated command lines, temporary execution paths (`/tmp/`, `/dev/shm/`, `AppData\Local\Temp`), and immediate outbound network connections.
4. Record confirmed detections with explicit `MITRE ATT&CK` technique IDs (`T1059`, `T1218`, `T1105`) and store-verified citations.
