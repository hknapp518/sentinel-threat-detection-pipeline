"""Execute the built KQL regression harness using an existing Azure CLI login."""
import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID

from build_detection import build


def check_response(response):
    if response.get('error'):
        raise RuntimeError('Azure returned a query error or partial query failure')
    tables = [t for t in response.get('tables', []) if t.get('name') == 'PrimaryResult']
    if len(tables) != 1 or [c['name'] for c in tables[0]['columns']] != ['Failure', 'DeviceName']:
        raise RuntimeError('Missing or unexpected test result schema')
    failures = tables[0]['rows']
    if failures:
        raise RuntimeError('KQL regression failures: ' + json.dumps(failures))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--workspace-id', required=True, help='Log Analytics workspace/customer GUID, not its name')
    args = parser.parse_args()
    workspace = str(UUID(args.workspace_id))
    az = shutil.which('az')
    if not az:
        raise SystemExit('Install Azure CLI and run az login first')
    with tempfile.TemporaryDirectory() as folder:
        body = Path(folder) / 'query.json'
        body.write_text(json.dumps({'query': build()['ThreatFox_IP_Port.tests.kql']}), encoding='utf-8')
        result = subprocess.run([
            az, 'rest', '--method', 'post',
            '--url', f'https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query',
            '--resource', 'https://api.loganalytics.io',
            '--headers', 'Content-Type=application/json', '--body', '@' + str(body),
            '--output', 'json'
        ], capture_output=True, text=True, check=True)
    check_response(json.loads(result.stdout))
    print('PASS: real KQL engine returned zero regression failures. No data ingested; no rule deployed.')


if __name__ == '__main__':
    main()
