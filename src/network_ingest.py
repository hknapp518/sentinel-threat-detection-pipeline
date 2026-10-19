
import os
import json

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from azure.monitor.ingestion import LogsIngestionClient

load_dotenv()

# Authenticate using our existing Entra ID application
credential = ClientSecretCredential(
    tenant_id=os.environ["AZURE_TENANT_ID"],
    client_id=os.environ["AZURE_CLIENT_ID"],
    client_secret=os.environ["AZURE_CLIENT_SECRET"]
)

# Connect to Azure Monitor
client = LogsIngestionClient(
    endpoint=os.environ["AZURE_LOGS_INGESTION_ENDPOINT"],
    credential=credential
)

# Load simulated network events
with open("data/network_events.json", encoding="utf-8") as file:
    events = json.load(file)

# Ensure every record is explicitly labeled simulated
if not events or not all(
    event.get("IsSimulated") is True for event in events
):
    raise ValueError("All network events must be simulated.")

print(f"Prepared {len(events)} simulated network events.")

# Upload to the network telemetry DCR
client.upload(
    rule_id=os.environ["AZURE_NETWORK_DCR_IMMUTABLE_ID"],
    stream_name="Custom-SOCNetworkEvents_CL",
    logs=events
)

print("Network telemetry ingestion request succeeded.")
