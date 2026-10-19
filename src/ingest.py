import os
import requests
from dotenv import load_dotenv

# Load the API key from .env file
load_dotenv()

api_key = os.getenv("THREATFOX_API_KEY")

if not api_key:
    raise ValueError("ThreatFox API key is missing.")

# ThreatFox API endpoint
url = "https://threatfox-api.abuse.ch/api/v1/"

# Request indicators from the last 24 hours
payload = {
    "query": "get_iocs",
    "days": 1
}

headers = {
    "Auth-Key": api_key
}

response = requests.post(
    url,
    json=payload,
    headers=headers,
    timeout=30
)

response.raise_for_status()

data = response.json()

print("ThreatFox API response status:")
print(data.get("query_status"))

print("\nNumber of indicators returned:")
print(len(data.get("data") or []))


import json

if data.get("data"):
    print("\nSample ThreatFox indicator:")
    print(json.dumps(data["data"][0], indent=4))


from collections import Counter

indicators = data.get("data") or []

ioc_types = Counter(
    indicator.get("ioc_type", "unknown")
    for indicator in indicators
)

print("\nThreatFox IOC Type Distribution:")
for ioc_type, count in ioc_types.most_common():
    print(f"{ioc_type}: {count}")


from normalize import normalize_indicator
import json

if indicators:
    normalized = normalize_indicator(indicators[0])

    print("\nNormalized ThreatFox Indicator:")
    print(json.dumps(normalized, indent=4))


# Validate all retrieved indicators
normalized_indicators = []
failed_indicators = []

for indicator in indicators:
    try:
        normalized_indicators.append(
            normalize_indicator(indicator)
        )
    except (ValueError, TypeError, KeyError) as error:
        failed_indicators.append({
            "id": indicator.get("id"),
            "error": str(error)
        })

print("\n=== Data Quality Report ===")
print(f"Total indicators: {len(indicators)}")
print(f"Successfully normalized: {len(normalized_indicators)}")
print(f"Failed normalization: {len(failed_indicators)}")
print(
    f"Missing LastSeen: "
    f"{sum(i['LastSeen'] is None for i in normalized_indicators)}"
)


# Check for duplicate indicators
unique_keys = {
    (i["IOCType"], i["IOC"])
    for i in normalized_indicators
}

duplicate_count = len(normalized_indicators) - len(unique_keys)

print("\n=== Deduplication Report ===")
print(f"Total records: {len(normalized_indicators)}")
print(f"Unique IOC/type combinations: {len(unique_keys)}")
print(f"Duplicate combinations: {duplicate_count}")


# Export normalized sample for Azure table schema
import json

with open(
    "data/sample_events.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(
        [
    i for i in normalized_indicators
    if i["IOCType"] in ("ip:port", "domain", "url")
][:100],
        file,
        indent=4
    )

print("Azure sample JSON file created successfully.")
