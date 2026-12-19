---
name: timeline_overview
description: Deterministic event volume, source distribution, and UTC time bounds for a case.
version: "1.0"
default_limit: 200
timeout_seconds: 15.0
params:
  - name: case_id
    type: string
    required: true
    description: Target case identifier (auto-bound when omitted).
---
SELECT
    source_type,
    COUNT(*) AS event_count,
    MIN(effective_timestamp_utc) AS first_seen_utc,
    MAX(effective_timestamp_utc) AS last_seen_utc
FROM effective_events
WHERE case_id = $case_id
GROUP BY source_type
ORDER BY event_count DESC, source_type ASC
