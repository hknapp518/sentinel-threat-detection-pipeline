"""Build the deployable query, ARM template and SAME-LOGIC KQL regression harness.

Standard library only. Building does not execute KQL or deploy Azure resources.
"""
import json
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]


def build(root=ROOT):
    metadata = json.loads((root / 'detections/ThreatFox_IP_Port.rule.json').read_text())
    UUID(metadata['id'])
    if type(metadata['minimumConfidence']) is not int or not 0 <= metadata['minimumConfidence'] <= 100:
        raise ValueError('minimumConfidence must be an integer from 0 to 100')
    if metadata['queryFrequency'] != 'PT15M' or metadata['queryPeriod'] != 'P7D':
        raise ValueError('Schedule must match the 15-minute event / 7-day intel windows')
    if metadata['severity'] not in ('Low', 'Medium', 'High', 'Informational'):
        raise ValueError('Invalid Sentinel severity')
    body = (root / 'detections/ThreatFox_IP_Port.function.kql').read_text()
    prefix = f"let MinimumConfidence = {metadata['minimumConfidence']};\n"
    query = prefix + 'let EvaluationTime = now();\n' + body + '''
let Network = SOCNetworkEvents_CL
    | project TimeGenerated, DeviceName=tostring(DeviceName), SourceIP=tostring(SourceIP),
              DestinationIP=tostring(DestinationIP), DestinationPort=toint(DestinationPort),
              Action=tostring(Action), IsSimulated=tobool(IsSimulated);
let Intel = ThreatFoxIndicators_CL
    | project TimeGenerated, IOC=tostring(IOC), IOCType=tostring(IOCType),
              MalwareFamily=tostring(MalwareFamily), Confidence=toint(Confidence),
              FirstSeen=todatetime(FirstSeen), LastSeen=todatetime(LastSeen);
CorrelateThreatFox(Network, Intel)
'''
    harness = prefix + 'let EvaluationTime = datetime(2026-10-19T13:00:00Z);\n' + body
    harness += (root / 'tests/fixtures.kql').read_text() + '''
let Actual = materialize(CorrelateThreatFox(NetworkFixture, IntelFixture)
    | project DeviceName, Confidence, MalwareFamily, DetectionSeverity);
let Missing = Expected
    | join kind=leftanti Actual on DeviceName, Confidence, MalwareFamily, DetectionSeverity
    | extend Failure="Missing expected result";
let Unexpected = Actual
    | join kind=leftanti Expected on DeviceName, Confidence, MalwareFamily, DetectionSeverity
    | extend Failure="Unexpected result";
let Duplicates = Actual | summarize Rows=count() by DeviceName
    | where Rows != 1 | project DeviceName, Failure="Duplicate result";
union Missing, Unexpected, Duplicates
| project Failure, DeviceName
// PASS = zero rows, provided query execution itself succeeds without partial errors.
'''
    properties = {key: metadata[key] for key in (
        'displayName', 'description', 'queryFrequency', 'queryPeriod', 'severity')}
    properties.update({
        'query': query, 'enabled': "[parameters('enabled')]",
        'triggerOperator': 'GreaterThan', 'triggerThreshold': 0,
        'suppressionEnabled': False, 'suppressionDuration': 'PT1H',
        'eventGroupingSettings': {'aggregationKind': 'AlertPerResult'},
        'incidentConfiguration': {'createIncident': False},
        'entityMappings': [
            {'entityType': 'IP', 'fieldMappings': [{'identifier': 'Address', 'columnName': 'DestinationIP'}]},
            {'entityType': 'Host', 'fieldMappings': [{'identifier': 'HostName', 'columnName': 'DeviceName'}]}
        ],
        'customDetails': {'IOC': 'IOC', 'MalwareFamily': 'MalwareFamily', 'Confidence': 'Confidence'}
    })
    template = {
        '$schema': 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
        'contentVersion': metadata['version'] + '.0',
        'parameters': {'workspaceName': {'type': 'string'}, 'enabled': {'type': 'bool', 'defaultValue': False}},
        'resources': [{
            'type': 'Microsoft.OperationalInsights/workspaces/providers/alertRules',
            'apiVersion': '2024-03-01',
            'name': "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/" + metadata['id'] + "')]",
            'kind': 'Scheduled', 'properties': properties
        }]
    }
    return {'ThreatFox_IP_Port.kql': query, 'ThreatFox_IP_Port.tests.kql': harness,
            'ThreatFox_IP_Port.arm.json': json.dumps(template, indent=2) + '\n'}


if __name__ == '__main__':
    output = ROOT / 'build'
    output.mkdir(exist_ok=True)
    for name, content in build().items():
        (output / name).write_text(content, encoding='utf-8')
        print(f'Built {name}')
