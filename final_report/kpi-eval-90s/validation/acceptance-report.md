# KPI 5-window acceptance report

| Window | Status | Explicit Matches | Default-Allow Matches | Unmatched | Notes |
|---|---|---:|---:|---:|---|
| window1-client-baseline | review | 1 | 0 | 97 | client-a should match explicit allow-client-egress and allow-api-ingress rules |
| window2-quiet | pass | 0 | 0 | 0 | quiet window should have no meaningful traffic matches from demo clients |
| window3-monitor-allowed | pass | 1 | 98 | 0 | monitor-b should hit broad shared ingress rule |
| window4-batch-missing | pass | 0 | 1 | 53 | api-a to batch-d should appear as unmatched or missing-allow style dependency |
| window5-reporter-drift | pass | 1 | 99 | 0 | reporter-b should appear as a new dependency and outsider-c should remain denied if observed |
