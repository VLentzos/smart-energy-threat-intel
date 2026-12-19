#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze_to_misp.py  -  Analyse logs and stage findings into MISP as DRAFTS.

Reads canonical logs (JSON Lines), detects patterns matching the smart-energy
threat scenarios, and for every finding builds a structured MISP event.

APPROVAL MODEL (important):
    Findings are NOT approved on the command line. They are staged into MISP as
    DRAFTS - unpublished, distributed to your organisation only, and tagged
    workflow:state="draft" + workflow:todo="review". The analyst then reviews
    them INSIDE MISP, where feed correlations are visible, and approves by
    clicking Publish. Publishing is the approval act.

    This avoids "blind" approval: on the command line you cannot see whether a
    suspicious IP already matches ThreatFox / Rectifyq / other feeds. Inside
    MISP you can.

To avoid flooding MISP, a local state file (.pipeline_state.json) fingerprints
findings already staged, so re-running on overlapping logs will not create
duplicates.

Modes:
    # Dry-run (no MISP): write draft events to ./drafts/
    python3 analyze_to_misp.py --logs smart_energy_logs.jsonl

    # Stage drafts into MISP via REST API
    python3 analyze_to_misp.py --logs smart_energy_logs.jsonl \
        --misp --url https://localhost --key <AUTH_KEY>

Prerequisite in MISP: enable the built-in "workflow" taxonomy (and its tags)
so workflow:state and workflow:todo render. The smart-energy taxonomy, objects
and galaxy from the companion package must also be installed.
"""
import json, argparse, os, sys, uuid, ipaddress, hashlib
from collections import defaultdict

# --------------------------------------------------------------------------
# Object template UUIDs - must match the installed smart-energy package
# --------------------------------------------------------------------------
TPL = {
    "solar-inverter":      ("00835343-11ab-4de8-b969-43b6939a5592", "1"),
    "smart-meter":         ("58f800dc-2ec6-464d-aa50-b2ef7c6999fc", "1"),
    "scada-gateway":       ("767684af-11e5-48b6-8176-021012a4fd3c", "1"),
    "bess":                ("2e77f84b-125a-490e-a437-17bc12851a6e", "1"),
    "energy-installation": ("607e349d-3fd6-4193-a060-199de3d3917a", "1"),
}
LAN_NET = ipaddress.ip_network("10.20.0.0/24")
CLOUD_OK = {"198.51.100.7", "198.51.100.8"}
STATE_FILE = ".pipeline_state.json"

U = lambda: str(uuid.uuid4())


def is_external(ip):
    try:
        return ipaddress.ip_address(ip) not in LAN_NET and ip not in CLOUD_OK
    except ValueError:
        return False


def load_logs(path):
    logs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                logs.append(json.loads(line))
    return logs


# --------------------------------------------------------------------------
# DETECTION RULES - each returns a list of "findings"
# A finding is a dict holding everything needed to build a MISP event.
# --------------------------------------------------------------------------
def rule_cloud_fleet_hijack(logs):
    hits = [l for l in logs if l["event"] == "remote_command"
            and l.get("details", {}).get("via") == "cloud-api" and is_external(l["src_ip"])]
    findings = []
    by_ip = defaultdict(list)
    for l in hits:
        by_ip[l["src_ip"]].append(l)
    for ip, group in by_ip.items():
        if len(group) >= 5:  # bulk command to >=5 devices
            findings.append(_finding(
                scenario="Cloud-portal fleet hijack of DER inverters",
                device_class="solar-inverter-string", surface="cloud-api",
                grid_impact="mass-disconnect", cascading="lv-feeder",
                aggregation=["shared-cloud-platform", "single-vendor-monoculture"],
                safety="none", src_ip=ip, evidence=group,
                title="Cloud-portal fleet hijack: bulk curtailment/disconnect of inverters"))
    return findings


def rule_internet_takeover(logs):
    fails = defaultdict(list); findings = []
    for l in logs:
        if l["event"] == "web_login_failed" and is_external(l["src_ip"]):
            fails[(l["src_ip"], l["device_id"])].append(l)
    for l in logs:
        if l["event"] == "web_login_success" and is_external(l["src_ip"]):
            key = (l["src_ip"], l["device_id"])
            if len(fails.get(key, [])) >= 3:  # brute force -> success
                ev = fails[key] + [l]
                ev += [x for x in logs if x["event"] == "config_change"
                       and x["device_id"] == l["device_id"] and is_external(x["src_ip"])]
                findings.append(_finding(
                    scenario="Internet-exposed inverter / datalogger direct takeover",
                    device_class="solar-inverter-string", surface="web-ui",
                    grid_impact="protection-setting-tampering", cascading="local-installation",
                    aggregation=["shared-default-credentials"], safety="none",
                    src_ip=l["src_ip"], evidence=ev,
                    title="Direct inverter takeover via web UI (default credentials)"))
    return findings


def rule_ami_disconnect(logs):
    hits = [l for l in logs if l["event"] == "remote_disconnect" and is_external(l["src_ip"])]
    by_ip = defaultdict(list); findings = []
    for l in hits:
        by_ip[l["src_ip"]].append(l)
    for ip, group in by_ip.items():
        if len(group) >= 4:
            findings.append(_finding(
                scenario="AMI smart-meter remote disconnect abuse",
                device_class="smart-meter", surface="cloud-api",
                grid_impact="remote-disconnect-abuse", cascading="lv-feeder",
                aggregation=["shared-cloud-platform"], safety="none",
                src_ip=ip, evidence=group,
                title="Remote-disconnect abuse across multiple smart meters"))
    return findings


def rule_scada_pivot(logs):
    findings = []
    ext_conn = [l for l in logs if l["event"] == "external_connection" and is_external(l["src_ip"])]
    for c in ext_conn:
        writes = [l for l in logs if l["event"] == "southbound_write"
                  and l["device_id"] == c["device_id"] and l["src_ip"] == c["src_ip"]]
        if writes:
            findings.append(_finding(
                scenario="SCADA / datalogger gateway pivot to southbound control",
                device_class="scada-gateway", surface="modbus-tcp",
                grid_impact="power-output-manipulation", cascading="local-installation",
                aggregation=["single-vendor-monoculture"], safety="none",
                src_ip=c["src_ip"], evidence=[c] + writes,
                title="SCADA gateway: external connection -> southbound write commands"))
    return findings


def rule_bess_manipulation(logs):
    findings = []
    setp = [l for l in logs if l["event"] == "setpoint_change" and is_external(l["src_ip"])]
    for s in setp:
        ev = [s] + [l for l in logs if l["device_id"] == s["device_id"]
                    and l["event"] in ("interlock_warning", "bms_health")
                    and l["ts"] >= s["ts"]][:3]
        findings.append(_finding(
            scenario="BESS state-of-charge / charge-discharge manipulation (safety)",
            device_class="bess", surface="cloud-api",
            grid_impact="ramp-rate-manipulation", cascading="local-installation",
            aggregation=["shared-cloud-platform"], safety="thermal-runaway-risk",
            src_ip=s["src_ip"], evidence=ev,
            title="BESS manipulation (SoC / charge-rate) - safety concern"))
    return findings


def rule_meter_falsification(logs):
    findings = []
    for l in logs:
        if l["event"] == "firmware_push" and l.get("details", {}).get("signed") is False:
            ev = [l] + [x for x in logs if x["device_id"] == l["device_id"]
                        and x["event"] == "reading_anomaly"]
            findings.append(_finding(
                scenario="Smart-meter metering-data falsification",
                device_class="smart-meter", surface="firmware-ota",
                grid_impact="metering-data-falsification", cascading="local-installation",
                aggregation=["shared-vendor-firmware"], safety="none",
                src_ip=l["src_ip"], evidence=ev,
                title="Meter reading falsification via unsigned firmware"))
    return findings


def rule_firmware_ota(logs):
    hits = [l for l in logs if l["event"] == "firmware_update"
            and l.get("details", {}).get("signed") is False and is_external(l["src_ip"])]
    by_ip = defaultdict(list); findings = []
    for l in hits:
        by_ip[l["src_ip"]].append(l)
    for ip, group in by_ip.items():
        if len(group) >= 5:
            findings.append(_finding(
                scenario="Firmware / OTA supply-chain compromise across fleet",
                device_class="solar-inverter-string", surface="firmware-ota",
                grid_impact="availability-loss", cascading="aggregator-fleet",
                aggregation=["shared-vendor-firmware", "shared-cloud-platform"], safety="none",
                src_ip=ip, evidence=group,
                title="Unsigned OTA firmware across many identical devices (supply-chain)"))
    return findings



# --------------------------------------------------------------------------
# GENERIC AUTO-CATEGORISATION RULE
# Catches suspicious activity that does not match one of the seven named
# scenarios above, so unrecognised patterns are not silently dropped. It
# groups any WRITE/control-type event from an external source, per device,
# and classifies it by device class + grid impact heuristics. Confidence is
# deliberately lower ("possible") than the named rules ("probable"), since
# this is a catch-all rather than a scenario-specific match.
# --------------------------------------------------------------------------
WRITE_EVENTS = {"remote_command", "config_change", "setpoint_change",
                "southbound_write", "remote_disconnect", "firmware_update",
                "firmware_push"}

GENERIC_IMPACT_BY_DEVICE = {
    "solar-inverter": "power-output-manipulation",
    "smart-meter": "metering-data-falsification",
    "scada-gateway": "power-output-manipulation",
    "bess": "ramp-rate-manipulation",
}


def rule_generic_anomaly(logs):
    """Catch-all: any external-IP write/control event not already covered by
    a named scenario. Groups by (src_ip, device_id) so repeated benign noise
    from the same pair does not create many separate findings."""
    already_ids = set()
    for rule in (rule_cloud_fleet_hijack, rule_internet_takeover, rule_ami_disconnect,
                 rule_scada_pivot, rule_bess_manipulation, rule_meter_falsification,
                 rule_firmware_ota):
        for f in rule(logs):
            already_ids.update(f["devices"])

    hits = [l for l in logs if l["event"] in WRITE_EVENTS and is_external(l["src_ip"])
            and l["device_id"] not in already_ids]
    by_key = defaultdict(list)
    for l in hits:
        by_key[(l["src_ip"], l["device_id"])].append(l)

    findings = []
    for (ip, dev_id), group in by_key.items():
        dt = group[0]["device_type"]
        findings.append(_finding(
            scenario="Uncategorised anomaly (auto-detected)",
            device_class=dt, surface="unspecified",
            grid_impact=GENERIC_IMPACT_BY_DEVICE.get(dt, "availability-loss"),
            cascading="local-installation",
            aggregation=["single-vendor-monoculture"], safety="none",
            src_ip=ip, evidence=group,
            title=f"Unrecognised write/control activity on {dt} from external host"))
    return findings


RULES = [rule_cloud_fleet_hijack, rule_internet_takeover, rule_ami_disconnect,
         rule_scada_pivot, rule_bess_manipulation, rule_meter_falsification, rule_firmware_ota,
         rule_generic_anomaly]


def _finding(scenario, device_class, surface, grid_impact, cascading,
             aggregation, safety, src_ip, evidence, title):
    devices = sorted({e["device_id"] for e in evidence})
    return {
        "scenario": scenario, "device_class": device_class, "surface": surface,
        "grid_impact": grid_impact, "cascading": cascading, "aggregation": aggregation,
        "safety": safety, "src_ip": src_ip, "devices": devices,
        "device_type": evidence[0]["device_type"], "site": evidence[0]["site"],
        "evidence": evidence,
        "t_start": min(e["ts"] for e in evidence),
        "t_end": max(e["ts"] for e in evidence),
        "title": title,
    }


def fingerprint(f):
    """Stable id of a finding, for local de-duplication across runs."""
    basis = f'{f["scenario"]}|{f["src_ip"]}|{",".join(f["devices"])}|{f["t_start"][:10]}'
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Build a MISP DRAFT event from a finding
# --------------------------------------------------------------------------
def tag(n):
    return {"name": n}


def attr(t, rel, val, corr=True):
    return {"type": t, "object_relation": rel, "value": str(val), "uuid": U(),
            "disable_correlation": not corr}


def build_object(name, attrs):
    u, ver = TPL[name]
    return {"name": name, "meta-category": "misc", "uuid": U(), "distribution": "0",
            "template_uuid": u, "template_version": ver, "Attribute": attrs}


def build_draft_event(f):
    tags = [
        tag(f'smart-energy:device-class="{f["device_class"]}"'),
        tag(f'smart-energy:attack-surface="{f["surface"]}"'),
        tag(f'smart-energy:grid-impact="{f["grid_impact"]}"'),
        tag(f'smart-energy:cascading-potential="{f["cascading"]}"'),
        tag('smart-energy:detection-source="device-log"'),
        tag('smart-energy:data-confidence="possible"' if f["scenario"].startswith("Uncategorised") else 'smart-energy:data-confidence="probable"'),
        tag(f'misp-galaxy:smart-energy-threat-scenario="{f["scenario"]}"'),
        tag('eu-nis2:sector="energy"'),
        tag('tlp:amber'),
        # --- draft workflow markers (approval happens by publishing in MISP) ---
        tag('workflow:state="draft"'),
        tag('workflow:todo="review"'),
    ]
    for a in f["aggregation"]:
        tags.append(tag(f'smart-energy:aggregation-risk="{a}"'))
    if f["safety"] != "none":
        tags.append(tag(f'smart-energy:safety-impact="{f["safety"]}"'))

    inst = build_object("energy-installation", [
        attr("text", "installation-name", f["site"]),
        attr("text", "grid-connection-point", "from log/site mapping", corr=False),
        attr("counter", "device-count", len(f["devices"]), corr=False),
    ])
    dev_name = f["device_type"] if f["device_type"] in TPL else "solar-inverter"
    dev_attrs = [attr("text", "vendor", "VendorX")]
    if dev_name == "solar-inverter":
        dev_attrs += [attr("text", "model", "SUN-50K"),
                      attr("text", "inverter-type", "string", corr=False)]
    elif dev_name == "smart-meter":
        dev_attrs += [attr("text", "model", "MTR-DLMS")]
    elif dev_name == "scada-gateway":
        dev_attrs += [attr("text", "product", "DataLogger-G3")]
    elif dev_name == "bess":
        dev_attrs += [attr("text", "model", "PowerStack-200")]
    device = build_object(dev_name, dev_attrs)

    # IOC: the suspicious source IP (to_ids so it correlates with feeds)
    ip_attr = {"type": "ip-src", "category": "Network activity", "value": f["src_ip"],
               "to_ids": True, "uuid": U(),
               "comment": f'Suspicious source - {f["scenario"]}'}

    inst["ObjectReference"] = [{"referenced_uuid": device["uuid"],
                                "relationship_type": "contains", "uuid": U()}]

    # published: false + distribution "0" (your organisation only) => a true draft
    return {
        "uuid": U(),
        "info": f'[DRAFT] {f["title"]} - {f["site"]}',
        "date": f["t_start"][:10],
        "threat_level_id": "2",
        "analysis": "0",           # 0 = Initial (still under review)
        "distribution": "0",       # organisation only
        "published": False,        # NOT published => not shared until approved
        "Tag": tags,
        "Object": [inst, device],
        "Attribute": [ip_attr],
    }


# --------------------------------------------------------------------------
# MISP REST upload
# --------------------------------------------------------------------------
def post_to_misp(event, url, key):
    import urllib.request, ssl
    body = json.dumps(event).encode("utf-8")
    req = urllib.request.Request(url.rstrip("/") + "/events/add", data=body, method="POST")
    req.add_header("Authorization", key)
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/json")
    ctx = ssl.create_default_context(); ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # local self-signed MISP
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        data = json.loads(r.read().decode("utf-8"))
    ev = data.get("Event", {})
    return ev.get("id"), ev.get("attribute_count")


# --------------------------------------------------------------------------
# Local state (de-duplication)
# --------------------------------------------------------------------------
def load_state():
    if os.path.exists(STATE_FILE):
        return set(json.load(open(STATE_FILE)))
    return set()


def save_state(seen):
    json.dump(sorted(seen), open(STATE_FILE, "w"), indent=2)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Analyse logs and stage MISP drafts")
    ap.add_argument("--logs", default="smart_energy_logs.jsonl")
    ap.add_argument("--out", default="drafts", help="output folder (dry-run)")
    ap.add_argument("--misp", action="store_true", help="stage drafts into MISP")
    ap.add_argument("--url", default="https://localhost")
    ap.add_argument("--key", default=None, help="MISP auth key (for --misp)")
    ap.add_argument("--no-dedup", action="store_true", help="ignore local de-dup state")
    a = ap.parse_args()

    if a.misp and not a.key:
        sys.exit("Error: --misp requires --key <AUTH_KEY>")

    logs = load_logs(a.logs)
    print(f"Loaded {len(logs)} logs from '{a.logs}'.")

    findings = []
    for rule in RULES:
        findings += rule(logs)
    findings.sort(key=lambda f: f["t_start"])
    print(f"Detected {len(findings)} candidate findings.")

    seen = set() if a.no_dedup else load_state()
    new = [f for f in findings if fingerprint(f) not in seen]
    dup = len(findings) - len(new)
    if dup:
        print(f"Skipping {dup} finding(s) already staged (local de-dup).")
    if not new:
        print("Nothing new to stage."); return

    os.makedirs(a.out, exist_ok=True)
    staged = 0
    for i, f in enumerate(new, 1):
        event = build_draft_event(f)
        if a.misp:
            try:
                eid, ac = post_to_misp(event, a.url, a.key)
                print(f"  [{i}/{len(new)}] staged DRAFT in MISP: Event {eid} "
                      f"({ac} attributes) - {f['scenario']}")
                staged += 1
                seen.add(fingerprint(f))
            except Exception as ex:
                print(f"  [{i}/{len(new)}] MISP upload error: {ex}")
        else:
            path = os.path.join(a.out, f"draft_{i:02d}.json")
            json.dump(event, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            print(f"  [{i}/{len(new)}] wrote draft (dry-run): {path} - {f['scenario']}")
            staged += 1
            seen.add(fingerprint(f))

    if not a.no_dedup:
        save_state(seen)

    print("\n" + "-" * 74)
    print(f"Done. Staged {staged} draft(s) of {len(new)} new finding(s).")
    if a.misp:
        print("Next: open MISP, filter events by tag workflow:todo=\"review\",")
        print("review each with feed correlations visible, and click Publish to approve.")
    else:
        print(f"Drafts written to '{a.out}/'. Re-run with --misp --url ... --key ... to stage them.")


if __name__ == "__main__":
    main()
