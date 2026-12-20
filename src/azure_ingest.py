"""Upload normalized ThreatFox indicators to Azure Monitor Logs Ingestion."""
import json
import logging
import os
from pathlib import Path

from dotenv import load_dotenv
from azure.identity import DefaultAzureCredential
from azure.monitor.ingestion import LogsIngestionClient

LOG = logging.getLogger(__name__)
DEFAULT_INPUT = Path(__file__).resolve().parents[1] / "data" / "sample_events.json"


def read_records(path):
    with Path(path).open(encoding="utf-8") as handle:
        records = json.load(handle)
    if not isinstance(records, list) or not records:
        raise ValueError("Indicator input must be a nonempty JSON array")
    for record in records:
        if not isinstance(record, dict) or not record.get("IOC") or not record.get("IOCType"):
            raise ValueError("Every indicator must contain IOC and IOCType")
    return records


def upload_records(records, *, endpoint, rule_id, stream_name, client=None, batch_size=100):
    if not endpoint or not rule_id:
        raise ValueError("Azure ingestion endpoint and DCR immutable ID are required")
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    owns_client = client is None
    if owns_client:
        client = LogsIngestionClient(endpoint=endpoint, credential=DefaultAzureCredential())
    try:
        for start in range(0, len(records), batch_size):
            client.upload(rule_id=rule_id, stream_name=stream_name, logs=records[start:start + batch_size])
    finally:
        if owns_client:
            client.close()


def main():
    load_dotenv()
    logging.basicConfig(level=logging.INFO)
    records = read_records(DEFAULT_INPUT)
    upload_records(
        records,
        endpoint=os.environ["AZURE_LOGS_INGESTION_ENDPOINT"],
        rule_id=os.environ["AZURE_DCR_IMMUTABLE_ID"],
        stream_name="Custom-ThreatFoxIndicators_CL",
    )
    LOG.info("Uploaded %d ThreatFox records", len(records))


if __name__ == "__main__":
    main()
