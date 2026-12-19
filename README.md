# Smart-Energy Threat-Intelligence Pipeline

> **⚠️ Demo / simulation only — not connected to any real system.**
> Everything in this repository runs against **synthetic data**. No real
> company infrastructure, no real credentials or tokens, and no real
> customer data are included or required anywhere in this repo. It's safe
> to clone and run to see how the pipeline behaves end-to-end.

Turn device logs from smart-energy installations (solar inverters, smart meters,
SCADA gateways, battery storage) into structured **MISP events** — with a
human-in-the-loop approval step that happens **inside MISP**.

This is the analysis layer that sits next to the companion
`smart-energy-misp` package (taxonomy, objects and threat-scenario galaxy). The
pipeline produces events that use exactly those tags and objects.

> Current phase uses **synthetic data only**. Connecting to real production
> systems is a later, separate step that requires explicit authorisation.

---

## Architecture

```
             adapters/                          analyze_to_misp.py
 vendor  ┌─────────────┐   canonical logs   ┌──────────────────┐   drafts
 data ──▶│  translator  │──▶ (JSON Lines) ──▶ │ detection + build │──▶ MISP
         └──────────────┘                     └──────────────────┘  (unpublished)
                                                                          │
                                                        review + Publish  ▼
                                                                  approved event
```

Every source is normalised to one **canonical schema** (see
`canonical_schema.md`). The analyzer only ever sees canonical records, so it
never needs to know about any specific vendor. Adding a new system means adding
one adapter — nothing else changes.

---

## The approval model (why drafts, not terminal prompts)

Findings are **not** approved on the command line. The analyzer stages every
finding into MISP as a **draft**:

- `published: false` — not shared anywhere until approved
- `distribution: 0` — your organisation only
- tags `workflow:state="draft"` and `workflow:todo="review"`

You then review each draft **inside MISP** and click **Publish** to approve.
Publishing is the approval act.

The reason is correlation. On the command line you cannot see whether a
suspicious IP already matches a feed (ThreatFox, Rectifyq ICS-OT, URLhaus,
OpenPhish). Inside MISP you can — the draft is automatically correlated against
your feeds, so you approve with full context instead of blind.

A local state file (`.pipeline_state.json`) fingerprints findings already
staged, so re-running on overlapping logs does not create duplicates.

---

## Quickstart

```bash
# 1) Generate synthetic logs (no MISP needed)
python3 generate_logs.py --hours 24 --seed 42

# 2a) Dry-run: write draft events to ./drafts/ (no MISP needed)
python3 analyze_to_misp.py --logs smart_energy_logs.jsonl

# 2b) Stage drafts into MISP via REST API
python3 analyze_to_misp.py --logs smart_energy_logs.jsonl \
    --misp --url https://localhost --key <AUTH_KEY>
```

Then, in MISP: filter events by tag `workflow:todo="review"`, review each with
feed correlations visible, and click **Publish** on the ones you approve
(adjust distribution first if you intend to share).

---

## Detection rules

Seven rules, one per scenario in the smart-energy galaxy:

1. Cloud-portal fleet hijack — bulk curtailment/disconnect to many inverters from an external IP via the cloud API.
2. Internet-exposed takeover — repeated login failures then success, then a config change, from an external IP.
3. AMI remote-disconnect abuse — a surge of remote-disconnect commands across many meters.
4. SCADA gateway pivot — external connection to a gateway's management port followed by southbound write commands.
5. BESS manipulation (safety) — SoC / charge-rate setpoint change plus a thermal-interlock override.
6. Meter data falsification — unsigned firmware push plus a reading anomaly.
7. Firmware/OTA supply-chain — unsigned OTA to many identical devices.

Detection is based on **behavioural patterns** (e.g. a write command from an
external IP, repeated across devices in a short window), not on pre-labelled
fields in the logs.

---

## Adapters (connecting real systems)

Each adapter implements `BaseAdapter.to_canonical()` and yields canonical
records. See `adapters/base.py`.

### Huawei FusionSolar

`adapters/fusionsolar.py` converts FusionSolar Northbound API output
(`getDevList` + `getAlarmList`) into canonical records.

```bash
python3 -m adapters.fusionsolar examples/fusionsolar_sample.json out.jsonl
python3 analyze_to_misp.py --logs out.jsonl
```

Access notes (from Huawei's Northbound API integration guide):

- Needs an installer-created **Northbound/OpenAPI account**.
- Base URL `https://<region>.fusionsolar.huawei.com/thirdData/`; log in via
  `/thirdData/login` to get an XSRF token, then call `getStationList`,
  `getDevList`, `getAlarmList`.
- **Strict rate limits** and a **single concurrent session** per account —
  prefer a periodic pull over tight polling. A simpler alternative that fits
  the "customer sends us logs" model is SmartPVMS → **Export Device Logs**.

The adapter is a faithful translator: it maps what FusionSolar reports. Real
alarm data will not contain neatly labelled multi-device "attacks", so the
current rules may find nothing in a small real sample — that is expected. Rules
are extended as real signals are observed. Adding another platform (e.g. Power
Factors Drive/Unity, or a BESS EMS) is a new adapter under `adapters/`.

---

## MISP prerequisites

- Install the companion `smart-energy-misp` package (taxonomy, 5 object
  templates, threat-scenario galaxy). The object template UUIDs in
  `analyze_to_misp.py` must match it.
- Enable the built-in **workflow** taxonomy (for `workflow:state` /
  `workflow:todo` tags).
- Optionally add threat-intel feeds (ThreatFox, Rectifyq ICS-OT, URLhaus,
  OpenPhish) so drafts correlate against known indicators.

---

## Files

| File | Purpose |
|---|---|
| `canonical_schema.md` | The log schema every source normalises to. |
| `generate_logs.py` | Synthetic log generator (4 device classes, 7 attack episodes). |
| `analyze_to_misp.py` | Detection + MISP draft staging (approve by Publish). |
| `adapters/base.py` | Adapter interface. |
| `adapters/fusionsolar.py` | Huawei FusionSolar adapter. |
| `examples/fusionsolar_sample.json` | Sample FusionSolar Northbound input. |

---

## Requirements

Python 3.8+. Standard library only — no third-party packages required.

## License

See `LICENSE`. MIT is provided as a sensible default; confirm the choice with
Parity Platform before publishing.
