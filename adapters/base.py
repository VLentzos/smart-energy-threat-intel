# -*- coding: utf-8 -*-
"""
Base adapter interface.

An adapter converts one vendor/platform's native data into the project's
canonical log schema (see canonical_schema.md). The analysis engine only ever
consumes canonical records, so it never has to know about any specific vendor.

To support a new system, add one adapter that implements `to_canonical()` and
yields canonical dicts. Nothing else in the pipeline changes.
"""
from abc import ABC, abstractmethod

CANONICAL_FIELDS = ("ts", "device_type", "device_id", "site",
                    "src_ip", "event", "severity", "msg", "details")
DEVICE_TYPES = ("solar-inverter", "smart-meter", "scada-gateway", "bess")
SEVERITIES = ("info", "warning", "critical")


class BaseAdapter(ABC):
    """Abstract base class for all source adapters."""

    #: short adapter name, e.g. "fusionsolar"
    name = "base"

    @abstractmethod
    def to_canonical(self, raw):
        """Yield canonical records (dicts) from a vendor-native `raw` payload."""
        raise NotImplementedError

    # -- helpers shared by concrete adapters --------------------------------
    @staticmethod
    def record(ts, device_type, device_id, site, event, severity, msg,
               src_ip=None, **details):
        """Build one canonical record with light validation."""
        assert device_type in DEVICE_TYPES, f"bad device_type: {device_type}"
        assert severity in SEVERITIES, f"bad severity: {severity}"
        rec = {
            "ts": ts, "device_type": device_type, "device_id": device_id,
            "site": site, "src_ip": src_ip, "event": event,
            "severity": severity, "msg": msg,
        }
        if details:
            rec["details"] = details
        return rec

    @staticmethod
    def write_jsonl(records, path):
        """Write an iterable of canonical records to a JSON Lines file."""
        import json
        n = 0
        with open(path, "w", encoding="utf-8") as fh:
            for r in records:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                n += 1
        return n
