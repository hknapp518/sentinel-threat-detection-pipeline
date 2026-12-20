# Python pipeline: reliability improvements

The ThreatFox pipeline is split into independently testable functions for fetching, normalizing, deduplicating, exporting, and uploading records. API requests have a timeout, bounded retry/backoff for transient HTTP errors, and application-status validation. IOC normalization validates supported types, IPv4:port values, timestamps and confidence. Duplicates are removed by IOC/type, preferring the most recent LastSeen. JSON export uses atomic replacement. Azure ingestion uses DefaultAzureCredential (Azure CLI locally, managed identity or workload identity in Azure) and uploads records in configurable batches.

## Offline tests
```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Usage
```bash
python src/ingest.py
python src/azure_ingest.py
# Explicitly refresh lab timestamps to exercise one-hour KQL windows:
REFRESH_SIMULATED_TIMESTAMPS=true python src/network_ingest.py
```

Configure `THREATFOX_API_KEY`, `AZURE_LOGS_INGESTION_ENDPOINT`, `AZURE_DCR_IMMUTABLE_ID`, and `AZURE_NETWORK_DCR_IMMUTABLE_ID` in your local environment. Sign in with `az login` for local Azure testing. Azure permissions and DCR configuration must already exist. No secrets should be committed.

**Cautions:** `sample_events.json` exports at most 100 IOCs and is not a full-feed ingestion mechanism. The existing KQL matches IPv4:port indicators and simulated traffic only. Batching limits record count, not byte size. DCR schema compatibility, cloud ingestion, deduplication across separate runs, and actual Sentinel alerts require live validation. The sample network fixture has historical timestamps; timestamp refresh is opt-in and lab-only.

CI verification: run the GitHub Actions workflow on this branch before merging.
