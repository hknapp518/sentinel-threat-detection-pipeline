# Detection validation plan

Status: planned; results have not been recorded.

| Case | Expected behavior |
|---|---|
| Exact IP and port match | High severity |
| Known IP, different port | Medium severity |
| Unmatched IP | No result |
| Duplicate indicator | Latest indicator selected |
| Expired or low-confidence indicator | Future filtering requirement |
| Missing or malformed port | Future input validation requirement |

Use controlled synthetic events and a fixed indicator fixture for repeatable tests. Record actual output, query version, timestamp, discrepancies and tuning decisions. Validate the deployed analytics rule separately, including incident creation, entity mapping and lookback windows. Do not treat an IOC match alone as confirmed compromise.
