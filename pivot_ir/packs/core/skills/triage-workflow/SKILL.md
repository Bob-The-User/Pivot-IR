---
name: triage-workflow
description: Standard deterministic first-pass DFIR triage workflow using built-in hunts and pipelines.
triggers:
  - triage
  - initial review
  - first pass
  - overview
pipelines:
  - ingest_and_triage
  - artifact_strings_triage
allowed_tools:
  - core__ingest
  - hunt__timeline_overview
  - hunt__top_network_indicators
  - hunt__suspicious_process_activity
  - cli__strings
---
# Initial DFIR Triage Workflow

1. Confirm case TLP 2.0 classification and `offline_only` posture before running any tool.
2. Execute the deterministic `ingest_and_triage` pipeline for newly collected evidence files.
3. Review `timeline_overview` for volume, source-type distribution, and earliest/latest timestamps.
4. Pivot into `top_network_indicators` and `suspicious_process_activity` to identify anomalous hosts, users, IPs, and LOLBins.
5. Check for clock-skew misalignment across hosts before correlating cross-host timelines; adjust non-destructively with `pivot skew`.
6. For suspicious opaque binaries or memory dumps, run `artifact_strings_triage` (HITL-gated `local_sandbox`).
