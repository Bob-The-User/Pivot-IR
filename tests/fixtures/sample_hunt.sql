---
name: filter_by_action
description: Parameterized hunt filtering effective_events by action
version: "1.0"
default_limit: 50
timeout_seconds: 10.0
params:
  - name: case_id
    type: string
    required: true
  - name: action
    type: string
    required: true
---
SELECT event_id, action, host, effective_timestamp_utc
FROM effective_events
WHERE case_id = $case_id AND action = $action
ORDER BY effective_timestamp_utc ASC
