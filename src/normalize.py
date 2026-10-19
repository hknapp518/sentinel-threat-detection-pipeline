
from datetime import datetime, timezone

def normalize_indicator(indicator):
    return {
        "TimeGenerated": datetime.now(
            timezone.utc
        ).isoformat(),
        "IOC": indicator.get("ioc"),
        "IOCType": indicator.get("ioc_type"),
        "ThreatType": indicator.get("threat_type"),
        "MalwareFamily": indicator.get("malware_printable"),
        "Confidence": indicator.get("confidence_level"),
        "FirstSeen": (
    datetime.strptime(
        indicator["first_seen"],
        "%Y-%m-%d %H:%M:%S UTC"
    ).replace(tzinfo=timezone.utc).isoformat()
    if indicator.get("first_seen") else None
),
"LastSeen": (
    datetime.strptime(
        indicator["last_seen"],
        "%Y-%m-%d %H:%M:%S UTC"
    ).replace(tzinfo=timezone.utc).isoformat()
    if indicator.get("last_seen") else None
),

        "Reporter": indicator.get("reporter"),
        "Tags": indicator.get("tags") or []
    }
