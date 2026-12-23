"""Adapter contract. No remote code execution. Register only reviewed adapters."""


def fetch_window(start_utc, end_utc):
    """Implement vendor authentication and pagination in the collector.
    Yield stable source IDs. Report partial responses as errors."""
    raise NotImplementedError("Site-specific connector")


def normalise_user(row):
    return {
        "eid": str(row["id"]),
        "ts": row["utc"],
        "actor": row["subject_id"],
        "country": row.get("country_code", ""),
        "device": row.get("device_id", ""),
        "target": row.get("application_id", ""),
        "result": "0" if row["success"] is True else "failure",
    }
