---
name: suspicious_process_activity
description: Surface high-signal scripting engines, LOLBins, and shell execution events.
version: "1.0"
default_limit: 200
timeout_seconds: 15.0
params:
  - name: case_id
    type: string
    required: true
    description: Target case identifier (auto-bound when omitted).
  - name: keyword
    type: string
    required: false
    default: ""
    description: Optional case-insensitive substring filter applied to summary or process_name.
---
SELECT
    effective_timestamp_utc,
    event_id,
    artifact_id,
    host,
    user_name,
    process_name,
    action,
    summary
FROM effective_events
WHERE case_id = $case_id
  AND (
    LOWER(COALESCE(process_name, '')) LIKE '%powershell%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%pwsh%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%cmd.exe%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%wmic%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%mshta%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%rundll32%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%regsvr32%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%certutil%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%curl%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%wget%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%bash%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%python%'
  )
  AND (
    $keyword = ''
    OR LOWER(COALESCE(summary, '')) LIKE '%' || LOWER($keyword) || '%'
    OR LOWER(COALESCE(process_name, '')) LIKE '%' || LOWER($keyword) || '%'
  )
ORDER BY effective_timestamp_utc ASC, event_id ASC
