"""Normalize ThreatFox indicators for the Azure ingestion stream."""
from datetime import datetime, timezone

DATE_FORMAT = "%Y-%m-%d %H:%M:%S UTC"
ALLOWED_TYPES = {"ip:port", "domain", "url"}


def _parse_timestamp(value):
    if not value:
        return None
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    try:
        return datetime.strptime(value, DATE_FORMAT).replace(tzinfo=timezone.utc).isoformat()
    except ValueError as exc:
        raise ValueError(f"Invalid ThreatFox timestamp: {value!r}") from exc


def normalize_indicator(indicator, *, now=None):
    """Validate and normalize one IOC without changing the source record."""
    if not isinstance(indicator, dict):
        raise ValueError("Indicator must be an object")
    ioc_type = indicator.get("ioc_type")
    ioc = indicator.get("ioc")
    if ioc_type not in ALLOWED_TYPES:
        raise ValueError(f"Unsupported IOC type: {ioc_type!r}")
    if not isinstance(ioc, str) or not ioc.strip():
        raise ValueError("IOC must be a nonempty string")
    ioc = ioc.strip()
    if ioc_type == "ip:port":
        from ipaddress import ip_address
        try:
            host, port_text = ioc.rsplit(":", 1)
            # Current KQL parser supports IPv4 only.
            if ip_address(host).version != 4:
                raise ValueError("IPv6 IP:port indicators are not supported")
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ValueError("Port must be between 1 and 65535")
            ioc = f"{host}:{port}"
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid IPv4:port IOC: {ioc!r}") from exc

    confidence = indicator.get("confidence_level")
    if confidence is not None:
        try:
            confidence = int(confidence)
        except (ValueError, TypeError) as exc:
            raise ValueError("Confidence must be an integer") from exc
        if not 0 <= confidence <= 100:
            raise ValueError("Confidence must be between 0 and 100")

    now = now or datetime.now(timezone.utc)
    return {
        "TimeGenerated": now.astimezone(timezone.utc).isoformat(),
        "IOC": ioc,
        "IOCType": ioc_type,
        "ThreatType": indicator.get("threat_type"),
        "MalwareFamily": indicator.get("malware_printable"),
        "Confidence": confidence,
        "FirstSeen": _parse_timestamp(indicator.get("first_seen")),
        "LastSeen": _parse_timestamp(indicator.get("last_seen")),
        "Reporter": indicator.get("reporter"),
        "Tags": indicator.get("tags") if isinstance(indicator.get("tags"), list) else [],
    }
