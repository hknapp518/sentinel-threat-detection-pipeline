# Detection-as-Code: Terraform lab foundation

**Status: committed, not deployed or end-to-end validated.** Three KQL queries are version controlled and Terraform defines scheduled Microsoft Sentinel analytics rules. GitHub Actions runs local unit tests, Terraform formatting and Terraform validation; it does not authenticate to Azure or deploy.

## Detections
- `exact-c2-match.kql`: high-severity exact destination IP and port.
- `suspicious-ip-match.kql`: medium-severity known destination IP on a different port.
- `repeated-c2-traffic.kql`: high-severity three or more exact matches in one hour.

The queries currently filter `IsSimulated == true` and are **lab-only**. They require tuning, freshness/confidence filtering, entity mapping, IPv6 handling and real-telemetry adaptation before production use.

## Local checks
```bash
python -m unittest discover -s tests -v
terraform -chdir=infra/terraform fmt -check
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform validate
```

## Manual Azure test and deployment
1. Set up an existing Sentinel-enabled Log Analytics workspace, both custom tables, DCRs, ingestion permissions, and an Azure CLI login with suitable RBAC.
2. Copy `infra/terraform/terraform.tfvars.example` to `infra/terraform/terraform.tfvars`, enter the subscription, resource group and workspace, and leave `enable_rules = false` initially. Never commit your actual tfvars or state.
3. In `infra/terraform`, run `terraform init` then `terraform plan`. Review the no-rule plan first. Set `enable_rules = true`, rerun `terraform plan`, and review all three proposed rules.
4. Only after approval, run `terraform apply` from `infra/terraform`. **Terraform state may contain sensitive metadata**: use a secure remote backend for collaborative/long-lived environments.
5. Refresh synthetic network event timestamps; the existing fixture is from October 2026 and will not match the one-hour lookback. Add three fresh exact-match events to test repeated communication.
6. Verify queries, rules, alerts, incidents, lookback windows, entity mapping, and false-positive behavior in Sentinel. Entity mappings are not configured yet.

This foundation does not claim that Terraform validation or Azure deployment has passed. No automatic deployment or GitHub-to-Azure identity has been configured.
