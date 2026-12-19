---
name: top_network_indicators
description: Top observed source and destination IP pairs across normalized case events.
version: "1.0"
default_limit: 100
timeout_seconds: 15.0
params:
  - name: case_id
    type: string
    required: true
    description: Target case identifier (auto-bound when omitted).
  - name: min_hits
    type: int
    required: false
    default: 1
    description: Minimum event count threshold per IP pair.
---
SELECT
    COALESCE(src_ip, '') AS src_ip,
    COALESCE(dst_ip, '') AS dst_ip,
    COUNT(*) AS hit_count,
    MIN(effective_timestamp_utc) AS first_seen_utc,
    MAX(effective_timestamp_utc) AS last_seen_utc
FROM effective_events
WHERE case_id = $case_id
  AND (src_ip IS NOT NULL OR dst_ip IS NOT NULL)
GROUP BY COALESCE(src_ip, ''), COALESCE(dst_ip, '')
HAVING COUNT(*) >= $min_hits
ORDER BY hit_count DESC, src_ip ASC, dst_ip ASC
