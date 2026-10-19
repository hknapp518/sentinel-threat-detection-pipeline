# ThreatFox SOC Engineering Case Study

A home lab connecting ThreatFox intelligence collection, custom Azure Monitor ingestion,
and KQL network correlation. Network events are simulated. Indicators are intelligence
claims, not proof of compromise. Never connect to indicator addresses for this exercise.

## Existing collection and investigation

- `src/ingest.py`: retrieves one day's ThreatFox IOCs, normalizes them and exports up to
  100 IP/domain/URL records. Its duplicate report counts duplicates; it does not remove them.
- `src/normalize.py`: maps the API fields and timestamps. Full validation of missing fields
  is not implemented yet.
- `src/azure_ingest.py`: uploads those records through a DCR stream to `ThreatFoxIndicators_CL`.
- `src/network_ingest.py`: uploads explicitly simulated records to `SOCNetworkEvents_CL`.
- `detections/ThreatFox_IP_Correlation.kql`: original IP-only correlation with inline events.
  Kept as the original investigation example.

The repository contains scripts and sample records; it does not establish that every Azure
operation has succeeded. The historic October 14 samples will not match a current 15-minute
window. Use the fixed-clock regression harness to test logic without changing historical evidence.

## Detection as code addition

1. Author the reusable KQL function in `detections/ThreatFox_IP_Port.function.kql`.
2. Version rule ID, description, schedule and confidence policy in `.rule.json`.
3. Build the live-table query, ARM deployment and same-function regression harness.
4. Run offline packaging checks on pushes and pull requests.
5. Run the real KQL harness in Log Analytics, then optionally deploy the rule **disabled**.

```powershell
python -m unittest discover -s tests -v
python tools/build_detection.py
```

Those commands need only Python's standard library. They do not execute KQL.
Open `build/ThreatFox_IP_Port.tests.kql` and run the ENTIRE query in Azure Log Analytics
(not Defender Advanced Hunting). **Zero rows with successful query execution means PASS**.
All fixtures are inline documentation IPs; no ingestion or threat-intelligence API call is needed.
Alternatively, after `az login`, execute and enforce the result:

```powershell
python tools/run_kql_tests.py --workspace-id YOUR-WORKSPACE-GUID
```

See [the hands-on walkthrough](docs/detection-as-code.md) for the experiment, deployment,
limitations and how to describe what has actually been demonstrated.
