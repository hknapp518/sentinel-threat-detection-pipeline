# Sentinel Threat Detection Pipeline | ThreatFox

**Status: In development — Azure end-to-end validation pending**

A Python-based threat intelligence pipeline for Microsoft Sentinel that retrieves ThreatFox indicators, normalizes records, uploads custom telemetry and correlates network destinations with known indicators.

## Architecture

```mermaid
flowchart TD
 A[ThreatFox API] --> B[Python normalization]
 B --> C[Azure Monitor Logs Ingestion]
 C --> D[ThreatFoxIndicators_CL]
 E[Simulated network events] --> F[SOCNetworkEvents_CL]
 D --> G[KQL correlation]
 F -. Planned live-table correlation .-> G
 G -. Planned validation .-> H[Sentinel analytics and incidents]
```

## Implementation status

| Component | Status |
|---|---|
| ThreatFox API retrieval and normalization | Source implemented |
| Azure Monitor ingestion scripts | Source implemented |
| Simulated network ingestion | Source implemented |
| IP and port correlation | KQL prototype using inline simulated events |
| Normalization unit tests | Added; execution pending |
| Scheduled analytics, live-table correlation and SOAR | Pending validation |

## Setup

Use Python 3.10+ in a virtual environment. From the repository root, install dependencies with `pip install -r requirements.txt`. Copy `.env.example` to `.env` and configure your own credentials. Never commit secrets.

Run `python src/ingest.py` to retrieve and normalize indicators. This overwrites the local sample JSON. Azure upload requires preconfigured custom tables, DCRs, ingestion endpoint and appropriately scoped application permissions. Run `python src/azure_ingest.py` and `python src/network_ingest.py` only against your authorized lab.

Run `python -m unittest discover -s tests -v` for local normalization tests. See [validation plan](docs/validation.md) for KQL expectations.

## Limitations

The current KQL prototype uses inline simulated network events and a live threat-intelligence table. IP-only matches are weaker evidence than exact IP/port matches. Indicator freshness, confidence thresholds, IPv6 parsing, deduplication enforcement, retries and production deployment require further work. No production effectiveness or incident-generation claims are made.

Threat intelligence is sourced from [abuse.ch ThreatFox](https://threatfox.abuse.ch/). Treat indicators as untrusted data; do not connect to them.
