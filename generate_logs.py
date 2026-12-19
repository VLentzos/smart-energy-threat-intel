#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_logs.py  -  Synthetic log generator for smart-energy devices.

Produces realistic device logs (JSON Lines) for four device classes:
solar inverters, smart meters, SCADA gateways and battery storage systems.

The stream is MOSTLY normal operation, with a small number of ATTACK EPISODES
planted inside it. Each episode corresponds to one scenario from the
smart-energy threat galaxy. The analysis engine (analyze_to_misp.py) is then
expected to detect them.

No network access - it only writes a local file. Purely synthetic data.

Usage:
    python3 generate_logs.py                       # defaults
    python3 generate_logs.py --hours 24 --out logs.jsonl
    python3 generate_logs.py --seed 7              # reproducible output
"""
import json, random, argparse, ipaddress
from datetime import datetime, timedelta, timezone

# --------------------------------------------------------------------------
# Static assets - mirror the example installation used elsewhere
# --------------------------------------------------------------------------
SITES = [
    {"site": "Site-DEMO-IND-014", "scale": "sme-industrial",
     "feeder": "DSO-FEEDER-LV-22", "cloud": "portal.vendorx-cloud.example",
     "vendor": "VendorX"},
    {"site": "Site-HH-ATH-207", "scale": "household",
     "feeder": "DSO-FEEDER-LV-09", "cloud": "portal.vendorx-cloud.example",
     "vendor": "VendorX"},
    {"site": "Site-COM-THE-051", "scale": "rooftop-commercial",
     "feeder": "DSO-FEEDER-LV-22", "cloud": "portal.solacloud.example",
     "vendor": "SolarCo"},
]

# Legitimate networks / IPs
LAN_NET      = ipaddress.ip_network("10.20.0.0/24")   # local installation network
CLOUD_OK_IPS = ["198.51.100.7", "198.51.100.8"]          # legitimate VendorX cloud
# "Suspicious" external IPs (only appear inside attack episodes)
BAD_IPS = ["203.0.113.14", "203.0.113.9", "203.0.113.20", "203.0.113.77"]


def lan_ip(n):  # deterministic IP inside the local network for a device
    return str(LAN_NET.network_address + 10 + (n % 200))


def devices_for(site, kind, count):
    out = []
    for i in range(count):
        did = f"{kind[:3].upper()}-{site['site'].split('-')[-1]}-{i+1:02d}"
        out.append({"device_id": did, "site": site, "ip": lan_ip(i + hash(did) % 150)})
    return out


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def rec(ts, kind, dev, event, severity, msg, src_ip=None, **details):
    d = {
        "ts": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_type": kind,
        "device_id": dev["device_id"],
        "site": dev["site"]["site"],
        "src_ip": src_ip or dev["ip"],
        "event": event,
        "severity": severity,
        "msg": msg,
    }
    if details:
        d["details"] = details
    return d


# --------------------------------------------------------------------------
# NORMAL OPERATION (background noise) per device class
# --------------------------------------------------------------------------
def normal_event(ts, kind, dev):
    site = dev["site"]
    gw_ip = lan_ip(1)  # the gateway polls devices
    if kind == "solar-inverter":
        e = random.choice(["modbus_read", "power_report", "cloud_heartbeat", "status_ok"])
        if e == "modbus_read":
            return rec(ts, kind, dev, "modbus_read", "info",
                       "Modbus TCP read holding registers (telemetry poll)",
                       src_ip=gw_ip, unit_id=random.randint(1, 5), fn="0x03")
        if e == "power_report":
            return rec(ts, kind, dev, "power_report", "info",
                       "AC power output telemetry",
                       kw=round(random.uniform(5, 48), 1))
        if e == "cloud_heartbeat":
            return rec(ts, kind, dev, "cloud_heartbeat", "info",
                       "Heartbeat to vendor cloud portal",
                       src_ip=random.choice(CLOUD_OK_IPS), portal=site["cloud"])
        return rec(ts, kind, dev, "status_ok", "info", "Self-test OK")
    if kind == "smart-meter":
        e = random.choice(["dlms_read", "billing_read", "comms_heartbeat"])
        if e == "dlms_read":
            return rec(ts, kind, dev, "dlms_read", "info",
                       "DLMS/COSEM register read", obis="1.0.1.8.0.255",
                       kwh=round(random.uniform(1000, 9000), 2))
        if e == "billing_read":
            return rec(ts, kind, dev, "billing_read", "info", "Scheduled billing snapshot")
        return rec(ts, kind, dev, "comms_heartbeat", "info",
                   "AMI head-end heartbeat", bearer="cellular")
    if kind == "scada-gateway":
        e = random.choice(["modbus_poll", "mqtt_publish", "status_ok"])
        if e == "modbus_poll":
            return rec(ts, kind, dev, "modbus_poll", "info",
                       "Southbound Modbus poll of field devices", src_ip=dev["ip"],
                       targets=random.randint(4, 24))
        if e == "mqtt_publish":
            return rec(ts, kind, dev, "mqtt_publish", "info",
                       "Northbound telemetry publish", broker=site["cloud"])
        return rec(ts, kind, dev, "status_ok", "info", "Gateway health OK")
    if kind == "bess":
        e = random.choice(["soc_report", "cycle_status", "bms_health"])
        if e == "soc_report":
            return rec(ts, kind, dev, "soc_report", "info", "State-of-charge report",
                       soc=random.randint(20, 95))
        if e == "cycle_status":
            return rec(ts, kind, dev, "cycle_status", "info",
                       random.choice(["charging", "discharging", "idle"]))
        return rec(ts, kind, dev, "bms_health", "info", "BMS health nominal",
                   temp_c=round(random.uniform(18, 34), 1))
    return rec(ts, kind, dev, "status_ok", "info", "OK")


# --------------------------------------------------------------------------
# ATTACK EPISODES (patterns the analyzer is meant to catch)
# Each function returns a list of logs sharing a common time window.
# --------------------------------------------------------------------------
def ep_cloud_fleet_hijack(t0, inverters):
    """Bulk curtailment/disconnect commands to many inverters via the cloud API."""
    ip = random.choice(BAD_IPS)
    logs = [rec(t0, "solar-inverter", inverters[0], "cloud_api_auth", "warning",
                "Cloud portal admin login from new geolocation", src_ip=ip,
                portal=inverters[0]["site"]["cloud"], mfa=False)]
    for i, dev in enumerate(inverters):
        t = t0 + timedelta(seconds=8 + i * 3)
        logs.append(rec(t, "solar-inverter", dev, "remote_command", "critical",
                        "Bulk curtailment/disconnect command issued via cloud API",
                        src_ip=ip, command="set_active_power", value_pct=0,
                        via="cloud-api"))
    return logs


def ep_internet_takeover(t0, dev):
    """External IP: repeated login failures, then success + config change."""
    ip = random.choice(BAD_IPS)
    logs = []
    for i in range(6):
        logs.append(rec(t0 + timedelta(seconds=i * 4), "solar-inverter", dev,
                        "web_login_failed", "warning",
                        "Failed web UI login attempt", src_ip=ip, user="admin"))
    logs.append(rec(t0 + timedelta(seconds=28), "solar-inverter", dev,
                    "web_login_success", "critical",
                    "Web UI login success after repeated failures (default creds)",
                    src_ip=ip, user="admin", default_creds=True))
    logs.append(rec(t0 + timedelta(seconds=40), "solar-inverter", dev,
                    "config_change", "critical",
                    "Grid-protection setpoint modified via web UI", src_ip=ip,
                    param="anti_islanding", change="disabled"))
    return logs


def ep_ami_disconnect(t0, meters):
    """Sudden surge of remote-disconnect commands to many meters."""
    ip = random.choice(BAD_IPS)
    logs = [rec(t0, "smart-meter", meters[0], "ami_headend_auth", "warning",
                "AMI head-end operator session from unusual host", src_ip=ip)]
    for i, dev in enumerate(meters):
        logs.append(rec(t0 + timedelta(seconds=5 + i * 2), "smart-meter", dev,
                        "remote_disconnect", "critical",
                        "Remote disconnect relay command", src_ip=ip,
                        command="disconnect", via="ami-headend"))
    return logs


def ep_meter_falsification(t0, dev):
    """Meter reading manipulation / suspicious firmware push."""
    ip = random.choice(BAD_IPS)
    return [
        rec(t0, "smart-meter", dev, "firmware_push", "critical",
            "Unsigned firmware push to meter", src_ip=ip, signed=False),
        rec(t0 + timedelta(seconds=30), "smart-meter", dev, "reading_anomaly",
            "warning", "Consumption reading dropped inconsistently (possible tamper)",
            kwh_delta=-4200),
    ]


def ep_scada_pivot(t0, gw):
    """External connection to gateway management, then southbound write commands."""
    ip = random.choice(BAD_IPS)
    logs = [
        rec(t0, "scada-gateway", gw, "external_connection", "critical",
            "Inbound connection to gateway management port from internet",
            src_ip=ip, port=8080, auth="default-credentials"),
    ]
    for i in range(4):
        logs.append(rec(t0 + timedelta(seconds=15 + i * 6), "scada-gateway", gw,
                        "southbound_write", "critical",
                        "Modbus WRITE command issued southbound to field device",
                        src_ip=ip, fn="0x06", target_unit=random.randint(1, 8)))
    return logs


def ep_bess_manipulation(t0, dev):
    """SoC / charge-rate setpoint change from external IP (safety concern)."""
    ip = random.choice(BAD_IPS)
    return [
        rec(t0, "bess", dev, "setpoint_change", "critical",
            "State-of-charge / charge-rate setpoint changed from external host",
            src_ip=ip, param="charge_rate", value="max", via="ems-api"),
        rec(t0 + timedelta(seconds=20), "bess", dev, "interlock_warning", "critical",
            "Thermal interlock threshold override attempted", src_ip=ip,
            param="thermal_limit"),
        rec(t0 + timedelta(seconds=45), "bess", dev, "bms_health", "warning",
            "Cell temperature rising above nominal", temp_c=48.7),
    ]


def ep_firmware_ota(t0, inverters):
    """Suspicious OTA firmware to many identical devices (supply-chain)."""
    ip = random.choice(BAD_IPS)
    logs = []
    for i, dev in enumerate(inverters):
        logs.append(rec(t0 + timedelta(seconds=i * 4), "solar-inverter", dev,
                        "firmware_update", "critical",
                        "OTA firmware update from unrecognized source",
                        src_ip=ip, version="1.4.7-mod", signed=False))
    return logs


# --------------------------------------------------------------------------
# Main generator
# --------------------------------------------------------------------------
def generate(hours, seed, out_path):
    random.seed(seed)
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=hours)

    # Build a device fleet per site
    fleet = {"solar-inverter": [], "smart-meter": [], "scada-gateway": [], "bess": []}
    for site in SITES:
        n_inv = {"household": 1, "rooftop-commercial": 6, "sme-industrial": 24}[site["scale"]]
        fleet["solar-inverter"] += devices_for(site, "solar-inverter", n_inv)
        fleet["smart-meter"]    += devices_for(site, "smart-meter", max(1, n_inv // 2))
        fleet["scada-gateway"]  += devices_for(site, "scada-gateway", 1)
        fleet["bess"]           += devices_for(site, "bess", 1 if site["scale"] != "household" else 0)

    all_devs = [(k, d) for k, lst in fleet.items() for d in lst]

    logs = []
    # 1) Background noise: normal events across the whole window
    n_normal = hours * 60  # ~1 event/minute overall
    for _ in range(n_normal):
        ts = start + timedelta(seconds=random.randint(0, hours * 3600))
        kind, dev = random.choice(all_devs)
        logs.append(normal_event(ts, kind, dev))

    # 2) Plant attack episodes at random points in time
    site0_inv = [d for d in fleet["solar-inverter"] if d["site"]["site"] == "Site-DEMO-IND-014"]
    site0_meters = [d for d in fleet["smart-meter"] if d["site"]["site"] == "Site-DEMO-IND-014"]

    def at(frac):  # time point as a fraction of the window
        return start + timedelta(seconds=int(hours * 3600 * frac))

    episodes = []
    episodes += ep_cloud_fleet_hijack(at(0.15), site0_inv[:12])
    episodes += ep_internet_takeover(at(0.32), fleet["solar-inverter"][0])
    episodes += ep_ami_disconnect(at(0.48), site0_meters[:8] or fleet["smart-meter"][:4])
    episodes += ep_scada_pivot(at(0.60), fleet["scada-gateway"][0])
    episodes += ep_bess_manipulation(at(0.72), fleet["bess"][0])
    episodes += ep_meter_falsification(at(0.83), fleet["smart-meter"][0])
    episodes += ep_firmware_ota(at(0.91), site0_inv[:12])
    logs += episodes

    # Sort chronologically and write
    logs.sort(key=lambda r: r["ts"])
    with open(out_path, "w", encoding="utf-8") as fh:
        for r in logs:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    n_attack = len(episodes)
    print(f"Wrote {len(logs)} logs to '{out_path}'.")
    print(f"  - Normal events (noise): {len(logs) - n_attack}")
    print(f"  - Events inside attack episodes: {n_attack}")
    print(f"  - Fleet: {sum(len(v) for v in fleet.values())} devices across {len(SITES)} sites")
    print(f"  - Time window: {hours} hours")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Synthetic smart-energy log generator")
    ap.add_argument("--hours", type=int, default=24, help="duration in hours (default 24)")
    ap.add_argument("--seed", type=int, default=42, help="seed for reproducibility")
    ap.add_argument("--out", default="smart_energy_logs.jsonl", help="output file")
    a = ap.parse_args()
    generate(a.hours, a.seed, a.out)
