# -*- coding: utf-8 -*-
"""
Huawei FusionSolar adapter.

Converts FusionSolar Northbound API output into the project's canonical log
schema. It consumes two well-documented Northbound datasets:

  - device inventory   (getDevList)   -> device context (id, type, station)
  - alarm list         (getAlarmList) -> canonical records (the security signal)

Both are combined into a single JSON payload for this adapter, for example
exported by a small collector, or produced by the SmartPVMS "Export Device
Logs" function. See examples/fusionsolar_sample.json for the expected shape.

Notes on access (from Huawei's Northbound API integration guide):
  - Requires an installer-created Northbound/OpenAPI account.
  - Base URL: https://<region>.fusionsolar.huawei.com/thirdData/
  - Flow: /thirdData/login -> XSRF token -> getStationList / getDevList /
    getAlarmList. Strict rate limits and a single concurrent session per
    account, so a periodic pull (e.g. every few minutes) is recommended, not
    tight polling.

This adapter is deliberately faithful: it translates what FusionSolar reports.
Real alarm data will not contain neatly labelled "attacks"; the analyzer's
rules are tuned against the canonical vocabulary and will be extended as real
signals are observed.
"""
from datetime import datetime, timezone
from .base import BaseAdapter

# FusionSolar devTypeId -> canonical device_type.
# Values follow the Northbound Interface Reference; override via `type_map` if
# your plant uses different ids.
DEFAULT_TYPE_MAP = {
    1:  "solar-inverter",   # string inverter
    38: "solar-inverter",   # residential inverter
    17: "smart-meter",      # grid/power meter
    47: "smart-meter",      # power sensor
    39: "bess",             # battery / ESS (e.g. LUNA2000)
    62: "scada-gateway",    # SmartLogger / dongle (data logger gateway)
}

# FusionSolar alarm level (lev) -> canonical severity
LEV_TO_SEVERITY = {1: "critical", 2: "critical", 3: "warning", 4: "warning"}

# Best-effort mapping of alarm names to the canonical event vocabulary.
# Anything unmatched is passed through as "vendor_alarm" with the raw name kept
# in details, so no information is lost.
NAME_TO_EVENT = [
    ("upgrade",        "firmware_update"),
    ("firmware",       "firmware_update"),
    ("login",          "web_login_failed"),
    ("password",       "web_login_failed"),
    ("configuration",  "config_change"),
    ("parameter",      "config_change"),
    ("remote",         "remote_command"),
    ("communication",  "comms_fault"),
    ("offline",        "comms_fault"),
]


def _ts_from_ms(ms):
    """FusionSolar raiseTime is epoch milliseconds -> ISO-8601 UTC."""
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)\
            .strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _classify(alarm_name):
    low = (alarm_name or "").lower()
    for needle, event in NAME_TO_EVENT:
        if needle in low:
            return event
    return "vendor_alarm"


class FusionSolarAdapter(BaseAdapter):
    name = "fusionsolar"

    def __init__(self, type_map=None):
        self.type_map = type_map or DEFAULT_TYPE_MAP

    def to_canonical(self, raw):
        """
        `raw` is a dict with:
          - "devices": list from getDevList (devId, devName, esnCode,
                       devTypeId, stationCode, ...)
          - "alarms":  list from getAlarmList (devId/esnCode, alarmName,
                       alarmCause, raiseTime, lev, stationCode, ...)
        Yields canonical records (one per alarm).
        """
        # index devices by id and by serial (esnCode) for lookup
        by_id, by_esn = {}, {}
        for d in raw.get("devices", []):
            dt = self.type_map.get(d.get("devTypeId"))
            if not dt:
                continue  # device class we don't model - skip
            entry = {"device_type": dt,
                     "device_id": d.get("esnCode") or str(d.get("devId")),
                     "site": d.get("stationCode") or "unknown-station"}
            if d.get("devId") is not None:
                by_id[d["devId"]] = entry
            if d.get("esnCode"):
                by_esn[d["esnCode"]] = entry

        for al in raw.get("alarms", []):
            dev = (by_id.get(al.get("devId"))
                   or by_esn.get(al.get("esnCode")))
            if not dev:
                continue  # alarm for a device class we don't model
            severity = LEV_TO_SEVERITY.get(al.get("lev"), "warning")
            event = _classify(al.get("alarmName"))
            yield self.record(
                ts=_ts_from_ms(al.get("raiseTime")),
                device_type=dev["device_type"],
                device_id=dev["device_id"],
                site=dev["site"],
                event=event,
                severity=severity,
                msg=al.get("alarmName") or "FusionSolar alarm",
                src_ip=al.get("src_ip"),  # usually absent in FusionSolar data
                vendor="huawei-fusionsolar",
                alarm_name=al.get("alarmName"),
                alarm_cause=al.get("alarmCause"),
                alarm_id=al.get("alarmId"),
            )


# --------------------------------------------------------------------------
# CLI: python3 -m adapters.fusionsolar input.json output.jsonl
# --------------------------------------------------------------------------
if __name__ == "__main__":
    import sys, json
    if len(sys.argv) != 3:
        print("usage: python3 -m adapters.fusionsolar <input.json> <output.jsonl>")
        raise SystemExit(1)
    raw = json.load(open(sys.argv[1], encoding="utf-8"))
    n = FusionSolarAdapter().write_jsonl(FusionSolarAdapter().to_canonical(raw), sys.argv[2])
    print(f"Wrote {n} canonical records to {sys.argv[2]}")
