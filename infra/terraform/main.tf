terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

variable "subscription_id" {
  type        = string
  description = "Azure subscription containing the Sentinel workspace."
}
variable "resource_group_name" {
  type        = string
  description = "Resource group containing the existing workspace."
}
variable "workspace_name" {
  type        = string
  description = "Existing Sentinel-enabled Log Analytics workspace."
}
variable "enable_rules" {
  type        = bool
  default     = false
  description = "Explicitly opt in to creating the lab analytics rules."
}

data "azurerm_log_analytics_workspace" "sentinel" {
  name                = var.workspace_name
  resource_group_name = var.resource_group_name
}

locals {
  rules = {
    exact = {
      name        = "ThreatFox - Exact C2 IP and Port Match (Lab)"
      description = "Matches simulated network telemetry against ThreatFox IP:port indicators."
      severity    = "High"
      query       = file("${path.module}/../../detections/exact-c2-match.kql")
    }
    different_port = {
      name        = "ThreatFox - Known C2 IP Different Port (Lab)"
      description = "Matches a known destination IP on a different port; requires investigation."
      severity    = "Medium"
      query       = file("${path.module}/../../detections/suspicious-ip-match.kql")
    }
    repeated = {
      name        = "ThreatFox - Repeated C2 Connections (Lab)"
      description = "Three or more exact-match simulated connections in one hour."
      severity    = "High"
      query       = file("${path.module}/../../detections/repeated-c2-traffic.kql")
    }
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "threatfox" {
  for_each                   = var.enable_rules ? local.rules : {}
  name                       = "threatfox-${each.key}-lab"
  log_analytics_workspace_id = data.azurerm_log_analytics_workspace.sentinel.id
  display_name               = each.value.name
  description                = each.value.description
  severity                   = each.value.severity
  enabled                    = true
  query                      = each.value.query
  query_frequency            = "PT1H"
  query_period               = "PT1H"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0
  tactics                    = ["CommandAndControl"]
  suppression_enabled        = false
  suppression_duration       = "PT1H"
}

output "scheduled_rule_ids" {
  value = { for key, rule in azurerm_sentinel_alert_rule_scheduled.threatfox : key => rule.id }
}
