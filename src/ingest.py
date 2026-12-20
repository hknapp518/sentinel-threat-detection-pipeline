"""Fetch, normalize and export ThreatFox IOCs for Azure ingestion."""
import json
import logging
import os
from collections import Counter
from pathlib import Path

import requests
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from .normalize import normalize_indicator
except ImportError:
    from normalize import normalize_indicator

API_URL = "https://threatfox-api.abuse.ch/api/v1/"
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "data" / "sample_events.json"
LOG = logging.getLogger(__name__)


def fetch_indicators(api_key, days=1, session=None):
    if not api_key:
        raise ValueError("THREATFOX_API_KEY is required")
    if not isinstance(days, int) or days < 1:
        raise ValueError("days must be a positive integer")
    owns_session = session is None
    if owns_session:
        session = requests.Session()
        retry = Retry(total=3, backoff_factor=1, status_forcelist=[429, 500, 502, 503, 504], allowed_methods={"POST"})
        session.mount("https://", HTTPAdapter(max_retries=retry))
    try:
        response = session.post(
            API_URL, json={"query": "get_iocs", "days": days},
            headers={"Auth-Key": api_key}, timeout=(10, 30),
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("ThreatFox response must be an object")
        status = payload.get("query_status")
        if status not in {"ok", "no_result"}:
            raise ValueError(f"ThreatFox query failed: {status!r}")
        indicators = payload.get("data") or []
        if not isinstance(indicators, list):
            raise ValueError("ThreatFox data must be a list")
        return indicators
    finally:
        if owns_session:
            session.close()


def normalize_and_deduplicate(indicators):
    """Keep the latest normalized record per IOC type/value."""
    unique = {}
    failures = []
    for index, indicator in enumerate(indicators):
        try:
            record = normalize_indicator(indicator)
            key = (record["IOCType"], record["IOC"])
            old = unique.get(key)
            if old is None or (record["LastSeen"] or "") > (old["LastSeen"] or ""):
                unique[key] = record
        except (ValueError, TypeError, KeyError) as exc:
            failures.append({"index": index, "error": str(exc)})
    return list(unique.values()), failures


def export_indicators(records, output=DEFAULT_OUTPUT, limit=100):
    if limit < 1:
        raise ValueError("limit must be positive")
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Atomic replacement prevents leaving a truncated export on failure.
    import tempfile
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as handle:
            temp_path = Path(handle.name)
            json.dump(records[:limit], handle, indent=2)
        temp_path.replace(output)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return min(len(records), limit)


def main():
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    indicators = fetch_indicators(os.getenv("THREATFOX_API_KEY"))
    records, failures = normalize_and_deduplicate(indicators)
    exported = export_indicators(records)
    counts = Counter(i["IOCType"] for i in records)
    LOG.info("Fetched=%d unique=%d rejected=%d exported=%d", len(indicators), len(records), len(failures), exported)
    LOG.info("IOC types: %s", dict(counts))
    for failure in failures[:5]:
        LOG.warning("Rejected IOC %s: %s", failure["index"], failure["error"])


if __name__ == "__main__":
    main()
