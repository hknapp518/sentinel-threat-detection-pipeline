# Detection-as-Code (lab foundation)

This feature is **not deployed or end-to-end validated**. It defines three version-controlled KQL detections and an opt-in Bicep deployment. GitHub Actions runs unit tests and compiles the template, but does **not** deploy anything to Azure.

## Rules
- `exact-c2-match.kql`: exact destination IP and port, high severity.
- `suspicious-ip-match.kql`: known destination IP but different port, medium severity; weaker evidence.
- `repeated-c2-traffic.kql`: at least three exact-match connections in one hour.

Queries intentionally filter `IsSimulated == true`; **do not use these as production detections** without adapting to real telemetry, tuning confidence/freshness, and adding entity mappings. IPv6 IOC parsing is not supported.

## Local validation
```bash
python -m unittest discover -s tests -v
az bicep build --file infra/sentinel-rules.bicep
```
Static checks are not substitutes for Sentinel KQL execution.

## Azure validation
1. Configure both custom tables and ingest fresh, controlled test events. The existing `data/network_events.json` uses October 2026 timestamps and will not trigger the one-hour lookback.
2. Run each KQL query in Logs and verify exact match, mismatched port, and repeated traffic cases. For the repeated rule, add at least three fresh exact-match events.
3. Inspect the compiled Bicep and run `az deployment group what-if --resource-group <rg> --template-file infra/sentinel-rules.bicep --parameters workspaceName=<workspace> enableRules=true`.
4. Only after review, deploy with `az deployment group create --resource-group <rg> --template-file infra/sentinel-rules.bicep --parameters workspaceName=<workspace> enableRules=true`.
5. Verify scheduled rules, alert creation, incidents, entity mapping, and tuning in the lab. **Entity mappings are not configured in this foundation.**

Deployment requires appropriate Azure RBAC, Sentinel onboarding, custom tables, DCRs, and current telemetry. No GitHub credentials or Azure secrets are required for CI; deployment is intentionally manual and opt-in.
