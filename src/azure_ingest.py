
import os
import json

from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from azure.monitor.ingestion import LogsIngestionClient

load_dotenv()

# Authenticate using Entra ID application
credential = ClientSecretCredential(
    tenant_id=os.environ["AZURE_TENANT_ID"],
    client_id=os.environ["AZURE_CLIENT_ID"],
    client_secret=os.environ["AZURE_CLIENT_SECRET"]
)

# Connect to the Azure Monitor ingestion endpoint
client = LogsIngestionClient(
    endpoint=os.environ["AZURE_LOGS_INGESTION_ENDPOINT"],
    credential=credential
)

# Load five normalized ThreatFox indicators
with open("data/sample_events.json", encoding="utf-8") as file:
    indicators = json.load(file)

print(f"Prepared {len(indicators)} ThreatFox indicators.")

# Send records to our custom Log Analytics table
client.upload(
    rule_id=os.environ["AZURE_DCR_IMMUTABLE_ID"],
    stream_name="Custom-ThreatFoxIndicators_CL",
    logs=indicators
)

print("ThreatFox ingestion request succeeded.")
