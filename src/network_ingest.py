"""Upload explicitly simulated network events to Azure Monitor."""
import logging
import os
import json
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

try:
    from .azure_ingest import upload_records
except ImportError:
    from azure_ingest import upload_records

LOG = logging.getLogger(__name__)
DEFAULT_INPUT = Path(__file__).resolve().parents[1] / "data" / "network_events.json"


def prepare_simulated_events(records, *, refresh_timestamps=False):
    if not records or not all(isinstance(event, dict) and event.get("IsSimulated") is True for event in records):
        raise ValueError("All network events must explicitly be simulated")
    prepared = [dict(event) for event in records]
    if refresh_timestamps:
        timestamp = datetime.now(timezone.utc).isoformat()
        for event in prepared:
            event["TimeGenerated"] = timestamp
    return prepared


def main():
    load_dotenv()
    logging.basicConfig(level=logging.INFO)
    # Opt-in: never silently change evidence timestamps.
    refresh = os.getenv("REFRESH_SIMULATED_TIMESTAMPS", "false").lower() == "true"
    with DEFAULT_INPUT.open(encoding="utf-8") as handle:
        records = json.load(handle)
    if not isinstance(records, list):
        raise ValueError("Network event input must be a JSON array")
    events = prepare_simulated_events(records, refresh_timestamps=refresh)
    upload_records(
        events,
        endpoint=os.environ["AZURE_LOGS_INGESTION_ENDPOINT"],
        rule_id=os.environ["AZURE_NETWORK_DCR_IMMUTABLE_ID"],
        stream_name="Custom-SOCNetworkEvents_CL",
    )
    LOG.info("Uploaded %d simulated network events", len(events))


if __name__ == "__main__":
    main()
