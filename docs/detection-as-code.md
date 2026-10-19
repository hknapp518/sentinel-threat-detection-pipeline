# Hands-on: make a detection change and prove its effect

## First experiment: confidence and coverage

1. Run the two local commands in the README. Seven offline checks should pass.
2. Run the entire built `build/ThreatFox_IP_Port.tests.kql` in Log Analytics. It must execute
   successfully and return zero failure rows. This is the actual KQL logic test.
3. In `detections/ThreatFox_IP_Port.rule.json`, change minimumConfidence from 75 to 76.
4. Rebuild and rerun the built KQL test. Expect missing results for `exact` and
   `window-boundary`, because their indicator confidence is 75. The offline tests can still
   pass: package correctness and detection correctness are different checks.
5. Restore 75, rebuild, rerun the KQL test, and confirm zero failure rows.

This demonstrates a concrete tradeoff: raising a threshold removes known matches. It does
not establish that either threshold is optimal for a production environment.

## What the rule does

- Uses ingested network and intelligence tables, not inline network events in the live query.
- Keeps only simulated, allowed connections in the last 15 minutes.
- Selects the latest ingested version of each IOC BEFORE checking confidence.
- Requires confidence 75–100 and a last observation (LastSeen, falling back to FirstSeen)
  within seven days, plus an ingestion record within seven days.
- Rejects invalid IPv4 addresses and ports outside 1–65535; excludes IPv6/domain/URL IOCs.
- Correlates exact IPv4 AND destination port using `join kind=inner`.
- Does not match events before indicator FirstSeen; collapses identical event tuples.
- Emits Medium severity. Confidence and an exact port match alone do not prove compromise.

The fixture harness checks an exact match, wrong port, clean IP, stale intel, low confidence,
null LastSeen fallback, a newer low-confidence update replacing an older high-confidence
record, duplicate intelligence/event rows, blocked traffic, non-simulated traffic, an old
event, future-dated intelligence, the exact event-window boundary, invalid port and stale ingestion.
Expected output is three unique matching event tuples, with the latest malware label.

## Deploy only after the engine test

The template expects existing custom tables and Sentinel onboarding in an existing workspace.
Python builds the ARM JSON from the same KQL function; there is no separately maintained
copy of the rule's detection logic. Build and validate do not prove live-table schema compatibility
until Azure has accepted the query against that workspace.

```powershell
az login
az account show
python tools/build_detection.py
az deployment group validate --resource-group YOUR-LAB-RG --template-file build/ThreatFox_IP_Port.arm.json --parameters workspaceName=YOUR-LAB-WORKSPACE enabled=false
az deployment group create --mode Incremental --resource-group YOUR-LAB-RG --template-file build/ThreatFox_IP_Port.arm.json --parameters workspaceName=YOUR-LAB-WORKSPACE enabled=false
```

Check the Azure subscription displayed by `az account show` before deployment. The stable
rule UUID updates the same rule on subsequent deployments. The template defaults disabled
and does not create incidents. To roll back, check out a previous reviewed Git commit,
rebuild, run both levels of tests and redeploy the same rule UUID. Removing a file from Git
alone does not delete the deployed rule.

## Optional GitHub-to-Azure pipeline setup

The push/PR workflow works without Azure credentials; its green result means OFFLINE
packaging and error-handling checks passed. Real KQL tests are a separate gate.

The manually triggered `deploy-lab.yml` runs real KQL regression tests, ARM validation,
then deploys disabled. It has not been configured or executed merely by adding its YAML.
After merging, configure GitHub environment `azure-lab` with variables AZURE_CLIENT_ID,
AZURE_TENANT_ID, AZURE_SUBSCRIPTION_ID, AZURE_RESOURCE_GROUP, AZURE_WORKSPACE_NAME,
AZURE_WORKSPACE_ID (the customer GUID). Configure an Entra federated credential with subject
`repo:hknapp518/SOC-Engineering-Case-Study:environment:azure-lab` and audience
`api://AzureADTokenExchange`. Grant the identity lab-scoped query permissions, Sentinel rule
write permissions and resource-group deployment permissions; do not use a subscription-wide
Owner role. Set environment reviewers if supported by your GitHub plan. No client secret is needed.
Azure setup requires the appropriate account permissions and is a separate hands-on step.

## Limits worth explaining

This is a lab rule, intentionally filtering `IsSimulated == true`. Seven-day freshness and
75 confidence are explicit lab policies, not ThreatFox expiry guarantees. Filtering staleness
and requiring ports can miss real threats; wrong-port hits remain useful hunting leads in
the original query. FirstSeen does not prove the address was malicious for its whole history.
Protocol is not correlated because this IOC representation does not specify transport.
An intel query period of seven days enables joins against older intel even though network
events are narrowed to 15 minutes. Measure query cost before applying this to large tables.
Current scheduling does not solve delayed ingestion or cross-run alert duplication at window
boundaries. Identical event-tuple collapse is not a general event-ID deduplication strategy.
No measured production false-positive reduction, deployment success or KQL-engine pass may
be claimed until observed. Preserve query output/screenshots after running the experiment.

References:
- https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2024-03-01/alertrules
- https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/overview
- https://learn.microsoft.com/en-us/azure/developer/github/connect-from-azure-openid-connect
