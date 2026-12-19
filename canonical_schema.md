# Canonical Log Schema

Every log the analysis engine consumes — whether synthetic, exported from a
customer, or pulled from a SCADA/monitoring platform through an adapter — is
normalised to a single JSON Lines format (one JSON object per line).

This schema is the **contract** between the data sources and the analyzer. The
analyzer never changes; each new source only needs an adapter that produces
records in this shape.

## Record fields

| Field         | Type   | Required | Description                                                        |
|---------------|--------|----------|--------------------------------------------------------------------|
| `ts`          | string | yes      | Event time, ISO-8601 UTC, e.g. `2026-07-14T00:43:40Z`.             |
| `device_type` | string | yes      | One of: `solar-inverter`, `smart-meter`, `scada-gateway`, `bess`.  |
| `device_id`   | string | yes      | Stable identifier of the device.                                   |
| `site`        | string | yes      | Installation / plant identifier the device belongs to.            |
| `src_ip`      | string | no       | Source IP that produced or triggered the record, if known.        |
| `event`       | string | yes      | Normalised event type (see below).                                |
| `severity`    | string | yes      | `info`, `warning`, or `critical`.                                  |
| `msg`         | string | yes      | Human-readable description.                                        |
| `details`     | object | no       | Free-form structured extras (protocol fields, values, etc.).      |

## Normalised event types (indicative)

Adapters map native/vendor event names onto this vocabulary so the detection
rules stay source-agnostic:

- Inverter: `modbus_read`, `power_report`, `cloud_heartbeat`, `remote_command`,
  `web_login_failed`, `web_login_success`, `config_change`, `firmware_update`
- Meter: `dlms_read`, `billing_read`, `remote_disconnect`, `firmware_push`,
  `reading_anomaly`
- Gateway: `modbus_poll`, `mqtt_publish`, `external_connection`,
  `southbound_write`
- BESS: `soc_report`, `cycle_status`, `bms_health`, `setpoint_change`,
  `interlock_warning`

## Example record

```json
{"ts":"2026-07-14T00:43:40Z","device_type":"solar-inverter","device_id":"SOL-014-01","site":"Site-DEMO-IND-014","src_ip":"193.201.54.9","event":"remote_command","severity":"critical","msg":"Bulk curtailment/disconnect command issued via cloud API","details":{"command":"set_active_power","value_pct":0,"via":"cloud-api"}}
```
