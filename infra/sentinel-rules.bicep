@description('Microsoft Sentinel Log Analytics workspace name')
param workspaceName string
@description('Location of the workspace')
param location string = resourceGroup().location
@description('Deploy scheduled rules only after manual validation; default false')
param enableRules bool = false

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource exact 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (enableRules) {
  name: guid(workspace.id, 'threatfox-exact-c2')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ThreatFox - Exact C2 IP and Port Match (Lab)'
    description: 'Matches simulated network traffic against ThreatFox IP:port indicators.'
    severity: 'High'
    enabled: true
    query: loadTextContent('../detections/exact-c2-match.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'CommandAndControl' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
  }
}

resource suspicious 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (enableRules) {
  name: guid(workspace.id, 'threatfox-ip-other-port')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ThreatFox - Known C2 IP Different Port (Lab)'
    description: 'Potential C2 destination IP contacted on a different port; investigate before escalation.'
    severity: 'Medium'
    enabled: true
    query: loadTextContent('../detections/suspicious-ip-match.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'CommandAndControl' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
  }
}

resource repeated 'Microsoft.SecurityInsights/alertRules@2024-03-01' = if (enableRules) {
  name: guid(workspace.id, 'threatfox-repeated-c2')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ThreatFox - Repeated C2 Connections (Lab)'
    description: 'Three or more simulated connections to an exact ThreatFox C2 IP:port in one hour.'
    severity: 'High'
    enabled: true
    query: loadTextContent('../detections/repeated-c2-traffic.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: [ 'CommandAndControl' ]
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
  }
}
