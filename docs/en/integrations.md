# Integrations

MiBee Steward stays focused on device discovery and inventory, but it ships official bridges to the surrounding observability ecosystem: Grafana dashboards for the metrics it exports, native Prometheus HTTP service discovery, notification channels for the chat platforms your team already uses, asset-sync tutorials for CMDB / monitoring systems (NetBox, Zabbix, GLPI), and webhook examples for automation tools.

## Grafana

MiBee exposes Prometheus metrics at `/metrics` (see the [deployment guide](deployment.md) for the Prometheus scrape config and bundled alert rules). The repo also ships five ready-to-import dashboards under [`deploy/grafana/`](https://github.com/Mi-Bee-Studio/MiBeeSteward/tree/main/deploy/grafana):

| Dashboard | Contents |
|---|---|
| `mibee-overview` | General health: devices by status, scan runs, heartbeat outcomes, API request rate, DB size |
| `mibee-devices` | Device fleet: online/offline counts, online ratio, type distribution, per-agent report age |
| `mibee-heartbeat` | Heartbeat health: outcome rates, failure share, p50/p95 probe latency by method |
| `mibee-probes` | Synthetic probes: up/down state by target, success ratio, probe duration, certificate expiry days |
| `mibee-scanner` | Scanner activity: run rates, duration quantiles, hosts discovered, scanner table growth |

### Import via provisioning (recommended)

Mount the whole `deploy/grafana/` directory into your Grafana container/host:

```yaml
# docker-compose.yml fragment
volumes:
  - ./deploy/grafana/provisioning/datasources:/etc/grafana/provisioning/datasources:ro
  - ./deploy/grafana/provisioning/dashboards:/etc/grafana/provisioning/dashboards:ro
  - ./deploy/grafana/dashboards:/var/lib/grafana/dashboards:ro
```

The bundled datasource provisioning expects Prometheus at `http://prometheus:9090`, edit `deploy/grafana/provisioning/datasources/prometheus.yml` if yours lives elsewhere. Dashboards appear in the `MiBee` folder on startup.

### Manual import

Grafana → Dashboards → Import → paste the JSON file contents → select your Prometheus datasource.

## Notification Channels

Notification rules (event → channel, see [Web UI](web-ui.md) → Settings → Notifications) can deliver to six channel types:

| Type | Config fields | Auth |
|---|---|---|
| `webhook` | `url`, optional `headers` map, optional `format` (`raw` \| `alert`, default `raw`), optional `source` (alert format only) | Custom headers (e.g. your receiver's token) |
| `email` | SMTP `host`/`port`/`username`/`password`, `from`, `to` | SMTP AUTH |
| `feishu` | `url`, optional `secret` | Feishu custom-bot HMAC signature (enable signature verification on the bot and paste the secret) |
| `wecom` | `url` | none (the webhook URL is the credential, treat it as secret) |
| `telegram` | `bot_token`, `chat_id` | Bot API token |
| `discord` | `url`, optional `username` | none (webhook URL is the credential) |

The four chat-platform channels are "formatted webhooks": MiBee translates each event into the platform's message format (a text message combining the subject and details). Use the generic `webhook` type when you want structured JSON instead. It has two payload formats:

**`raw` (default)** — Steward's own payload shape, unchanged:

```json
{
  "subject": "Device Lost: cam-01",
  "body": "Device: cam-01\nIP: 192.168.1.133\n...",
  "metadata": {
    "event_type": "device_lost",
    "device_name": "cam-01",
    "ip_address": "192.168.1.133",
    "mac_address": "...",
    "device_type": "camera",
    "detected_at": "2026-08-22T00:02:43Z"
  }
}
```

**`alert`** — a receiver-agnostic alert envelope for external alert centers (dedup, cooldown, escalation and fan-out become the receiver's job):

```json
{
  "type": "device_lost",
  "severity": "error",
  "title": "Device Lost: cam-01",
  "body": "Device: cam-01\nIP: 192.168.1.133\n...",
  "source": "mibee-steward",
  "source_ref": "aa:bb:cc:dd:ee:ff",
  "tags": { "device_name": "cam-01", "ip_address": "192.168.1.133", "mac_address": "aa:bb:cc:dd:ee:ff", "device_type": "camera" },
  "resolved": false,
  "dedup_key": "mibee-steward/device_lost/aa:bb:cc:dd:ee:ff",
  "occurred_at": "2026-08-22T00:02:43Z"
}
```

Semantics of the envelope:

- `type` is the change event type (`device_lost`, `device_recovered`, `device_added`, `device_changed`, `speaks_with_new`, `listen_port_added`), the probe liveness pair (`probe_failed` after 3 consecutive probe failures on a (target, vantage) track, `probe_recovered` on the first success after; `tags.vantage` names the track), or the agent fleet pair (`agent_offline` when an agent's `last_report_at` is stale past 10 minutes, `agent_recovered` on its next report), or the quality-episode pair (`quality_degraded` / `quality_recovered`, #720 — attributed 15-minute window drops; `resolved` pairs them like other recoveries); a test send posts `type: "test"`.
- `severity` maps deterministically: `device_lost`, `probe_failed`, `agent_offline` and `quality_degraded` → `error`; recoveries (`*_recovered`, including `quality_recovered`) and additions → `info`; identity changes, new conversations and new listen ports → `warning`. Steward never emits `critical` — escalation belongs to the receiving alert center.
- `resolved` is `true` for `*_recovered` events, and such events carry the **same `dedup_key` as the event they resolve** (the key's type segment is the firing event, e.g. `device_recovered` → key `…/device_lost/<ref>`), so receivers pair firing/resolved the way Alertmanager pairs group keys.
- `source_ref` is the stable device identity (MAC, falling back to IP, then name) and `dedup_key` is `<source>/<type>/<source_ref>` — receivers that key cooldown/dedup on it get stable per-device windows for free.
- `source` defaults to `mibee-steward` and can be overridden per channel (multiple Steward instances feeding one receiver).

This is a deliberately generic contract: no receiver is special-cased in Steward. Any alert center that ingests `{type, severity, title, body, dedup_key, resolved}` JSON works — for example a self-hosted [MiBeeBell](https://github.com/Mi-Bee-Studio/MiBeeBell) instance: register an ingest token with `default_source: mibee-steward`, point the channel URL at `http://<bell>:9080/api/ingest/webhook/<token>`, set the format to `alert`, and Steward events flow through Bell's dedup/cooldown/silence pipeline out to Bell's channels (WeCom/DingTalk/Feishu/Telegram/SMTP/…).

Every channel has a **Test send** button in the UI (Settings → Notifications → channel row), use it to verify delivery before wiring rules.

## Export Center: One-Click File Exports (All Ecosystems)

Assets → **Export & Integrations** renders the whole inventory (shared filters: status / network / search) into ready-to-import files for every supported ecosystem. Every artifact is generated from one **network-scoped** snapshot: in closed mode a restricted user exports only their granted networks; downloads and confirmation require `dashboard:manage` (admin). Every card has a preview, and "Copy full content" always emits the complete file (only the display is truncated).

API shape (also usable from scripts — see the n8n example below):

- `GET /api/v1/exports/formats` — the artifact catalog (id / name / category / formats).
- `GET /api/v1/exports/artifacts/{id}?format=…&status=&network_id=&search=…` — render one artifact.
- Compatibility routes remain: `/exports/ssh-config`, `/exports/zabbix` (`?version=6.0|7.0&monitored=1`), `/exports/netbox` (`?format=csv|json`).

| Category | Artifact (id) | Formats | Import location / usage |
|---|---|---|---|
| CI sources | `prometheus-http-sd` | http_sd JSON | Point `http_sd_configs` at this endpoint or the public `/sd`; targets carry `__scheme__`/`__metrics_path__`, zero relabel rules |
| | `prometheus-file-sd` | file_sd YAML | Air-gapped setups poll the file via `file_sd_configs.files` |
| | `netdata-targets` | YAML / txt | Scrape targets for Netdata's built-in Prometheus endpoint (`:19999/metrics`) |
| | `alerting-rules` | rules YAML | Prometheus `rule_files`; alerts route through Alertmanager (Steward generates the file — it does not run the alerting stack) |
| Monitoring | `zabbix` | zabbix_export JSON | Data collection → Hosts → Import; `version=6.0` (default; numeric-string enums, root key `groups`) or `7.0` (named enums, root key `host_groups`, `monitored_by`); imports DISABLED by default, `monitored=1` flips |
| | `librenms` | CSV / add_device JSON | POST each JSON body to `/api/v0/devices` (LibreNMS API token) |
| | `checkmk` | CSV | Setup → Hosts → Import (interactive column mapping; hostname + ipaddress are the essentials) |
| | `uptime-kuma` | backup JSON | Settings → Backup import (one ping monitor per device + one HTTP monitor per confirmed exporter; verify keys against your Kuma version) |
| IPAM | `netbox` | CSV / JSON | Data → IP Addresses → Import; JSON POSTs to `/api/ipam/ip-addresses/` (prefix from the owning network CIDR, /32 / /128 fallback) |
| | `nautobot` | CSV / JSON | `/api/ipam/ip-addresses/` (same convention as NetBox) |
| | `phpipam` | CSV | Administration → Import → IP addresses (`section`/`ip_addr`/`hostname`…) |
| | `teemip` | CSV | iTop / TeemIP CSV import (interactive column mapping) |
| ITAM | `snipe-it` | CSV | Snipe-IT importer (interactive mapping; `asset_tag` falls back to `STEW-<id>`) |
| | `glpi` | CSV / JSON | Assets → Computers → Import from file |
| | `inventory` | CSV / JSON | Generic inventory (network name / CIDR / site / lifecycle / owner) |
| Config backup | `ssh-config` | ssh_config | One Host block per device (port from detection; User from the linked SSH credential's **username** — secrets never leave the store) |
| | `oxidized` | router.db | Oxidized csv source (`hostname:ip:…:group`; credential columns empty, input/model configured Oxidized-side) |
| | `rancid` | router.db | RANCID `hostname;type;status;state` |
| Topology | `mermaid-topology` | Mermaid | Paste into any Mermaid renderer; network subgraphs + discovered links |
| | `drawio-topology` | draw.io XML | Open in diagrams.net; one column per network, orthogonal edges |
| Automation | `generic-json` | JSON / NDJSON | The generic feed for n8n / webhooks / scripts (see below) |
| | `ansible-inventory` | YAML / INI | `ansible -i inventory.yml all -m ping`; grouped per network, stable aliases |
| | `consul` | service definitions JSON | `{"service": …}` array for the Consul catalog |
| | `eureka` | NDJSON | One Eureka register document per line (the `POST /eureka/apps/{app}` body) |

**n8n / webhook feed**: an n8n HTTP Request node GETs this API directly (Header `Authorization: Bearer <token>`; log in once per run, see the login details in the next section); `format=ndjson` returns one device object per line for streaming consumers:

```http
GET {STEWARD}/api/v1/exports/artifacts/generic-json?format=json
Authorization: Bearer <token>
```

> **Boundary**: all of the above are **exports** — Steward does not build in alerting, dashboards, status pages or service registries; it only produces importable files/payloads. Running those stacks stays the target system's job.

## Asset Sync: NetBox, Zabbix, GLPI

Steward owns **discovery and identification**; your CMDB and monitoring systems own lifecycle management and alerting. The sync direction shown here is Steward → target: a small scheduled script pulls the asset list from Steward's REST API and upserts it into the target system. The reverse direction exists too — `POST /api/v1/devices` creates a manual device, `POST /api/v1/scanner/add-devices` imports scan results as assets.

> **No-script path:** Assets → **Export & Integrations** generates ready-to-import files for every supported ecosystem from the UI (Zabbix / NetBox / GLPI / Checkmk / LibreNMS / Snipe-IT / Ansible / phpIPAM… — the full catalog is in the next section, "Export Center"), with live previews and status/network/search filters, plus managed Prometheus service discovery (target preview, copyable URL, and one-click confirmation of detected exporters). Use the scripted path below when you need scheduling, custom field mapping, or reverse sync.

The Steward side is identical for every target system:

1. `POST /api/v1/auth/login` with `{"username", "password"}` → `{"token"}` (JWT, sent as `Authorization: Bearer <token>`). Tokens expire after `auth.token_expiry` (default 24h, production commonly 1h), so **log in once per run** — the login endpoint is rate-limited to 10 requests/min and the whole API to 600 requests/min/IP, both far above what a pagination loop needs.
2. `GET /api/v1/devices?limit=100&offset=N` pages through the fleet; the envelope is `{devices, total, limit, offset}` (page size clamps at 100). Filters mirror the UI: `status`, `type`, `network_id`, `tag_id`, `lifecycle_state`, …
3. One-shot alternative: `GET /api/v1/devices/export?format=json|csv` (same filters; default `csv`).

Shared fetch helper (Python 3.9+, `requests`):

```python
import requests

STEWARD = "http://192.0.2.10:8080"     # MiBee Steward center
STEWARD_USER, STEWARD_PASS = "CHANGE_THIS", "CHANGE_THIS"

http = requests.Session()

def all_devices() -> list[dict]:
    token = http.post(f"{STEWARD}/api/v1/auth/login",
                      json={"username": STEWARD_USER, "password": STEWARD_PASS},
                      timeout=10).json()["token"]
    hdr = {"Authorization": f"Bearer {token}"}
    devices, offset = [], 0
    while True:
        page = http.get(f"{STEWARD}/api/v1/devices", headers=hdr,
                        params={"limit": 100, "offset": offset},
                        timeout=30).json()
        devices += page["devices"]
        offset += 100
        if offset >= page["total"]:
            return devices
```

Fields worth mapping (the full device object is in the [API reference](api.md)):

| Steward field | Meaning | NetBox | Zabbix | GLPI |
|---|---|---|---|---|
| `name` | device name | `dns_name` (IPAM) / device name | `host` / visible `name` | `Computer.name` |
| `type` | `pc`/`server`/`switch`/… | device role (manual) | host group / inventory type | type (dropdown) |
| `brand`, `model` | vendor / model | device type | inventory `hardware` | manufacturer / product |
| `ip_address` | primary IP | IPAM address | agent interface `ip` | NetworkPort → IPAddress |
| `mac_address` | primary MAC | interface MAC | inventory `macaddress_a` | NetworkPort `mac` |
| `serial_number` | serial | device `serial` | inventory `serialno_a` | `Computer.serial` |
| `location` | free text | site / rack | inventory `location` | `Location` |
| `network_name` | logical LAN | site / tenant | host group | `Location` |
| `detected_services` | `ssh,http,…` | — | — | comment |
| `status` | `online`/`offline` | — (monitoring owns up/down) | — (monitoring owns) | — (lifecycle owns) |

> **Which key to upsert on?** Stable identity beats display name: prefer MAC or serial wherever the target stores them; the examples below match on name/IP for brevity.

### NetBox

Idempotent IPAM sync — one IP address per device, upserted by host address. Create an API token under NetBox → user profile → API tokens:

```python
NETBOX = "http://192.0.2.20"
NB_TOKEN = "CHANGE_THIS"

nb = requests.Session()
nb.headers.update({"Authorization": f"Token {NB_TOKEN}"})

for d in all_devices():
    if not d["ip_address"]:
        continue
    body = {
        # NetBox requires a mask length; adjust to your addressing plan
        "address": f"{d['ip_address']}/24",
        "dns_name": d["name"],
        "description": f"{d['type']} {d['brand']} {d['model']} [{d['status']}] via mibee-steward",
    }
    found = nb.get(f"{NETBOX}/api/ipam/ip-addresses/",
                   params={"address": d["ip_address"]}, timeout=30).json()
    if found["count"]:
        nb.patch(f"{NETBOX}/api/ipam/ip-addresses/{found['results'][0]['id']}/",
                 json=body, timeout=30)
    else:
        nb.post(f"{NETBOX}/api/ipam/ip-addresses/", json=body, timeout=30)
```

For CMDB-grade sync (device types, roles, sites, interfaces), create those parent objects first, key devices on MAC, and mark script-owned rows with a tag or custom field (`mibee` provenance) so deletes never touch manually curated assets.

### Zabbix

JSON-RPC at `api_jsonrpc.php`. Works on 6.0–7.x; Zabbix 6.4+ spells the login field `username` (≤ 6.2: `user`), and Zabbix 7.2+ also accepts a pre-minted API token sent as `Authorization: Bearer` instead of `user.login`. Look up the target host group by name first so the script is install-independent:

```python
ZABBIX = "http://192.0.2.21"
ZBX_USER, ZBX_PASS = "CHANGE_THIS", "CHANGE_THIS"

def zbx(method, params, auth=None):
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    if auth:
        payload["auth"] = auth
    data = requests.post(f"{ZABBIX}/api_jsonrpc.php", json=payload,
                         timeout=30).json()
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]

auth = zbx("user.login", {"username": ZBX_USER, "password": ZBX_PASS})
group = zbx("hostgroup.get", {"filter": {"name": ["Linux servers"]}}, auth)[0]

for d in all_devices():
    if not d["ip_address"]:
        continue
    iface = [{"type": 1, "main": 1, "useip": 1, "ip": d["ip_address"],
              "dns": "", "port": "10050"}]   # type 1 = Zabbix agent, by IP
    inv = {"location": d["location"], "serialno_a": d["serial_number"],
           "macaddress_a": d["mac_address"]}
    found = zbx("host.get", {"filter": {"host": d["name"]}}, auth)
    if found:
        zbx("host.update", {"hostid": found[0]["hostid"],
                            "interfaces": iface, "inventory": inv}, auth)
    else:
        zbx("host.create", {"host": d["name"],
                            "groups": [{"groupid": group["groupid"]}],
                            "interfaces": iface,
                            "status": 1,           # inventory-only: keep unmonitored
                            "inventory_mode": 1,   # manual — API values persist
                            "inventory": inv}, auth)

zbx("user.logout", [], auth)
```

Notes: `host.update` **replaces** the whole interface set — safe only when this script is the sole writer of these hosts. Devices without a real agent should stay `status: 1` (unmonitored); flip to monitored when the agent is deployed. Don't sync Steward's `online`/`offline` into Zabbix — availability is Zabbix's own job, and fighting over it breaks trigger logic.

### GLPI

GLPI 10 REST API (`apirest.php`). Enable the API and add an API client (Setup → General → API) to get the `App-Token`; the per-user token lives under My settings → API:

```python
GLPI = "http://192.0.2.22/apirest.php"
GLPI_APP_TOKEN = "CHANGE_THIS"
GLPI_USER_TOKEN = "CHANGE_THIS"

glp = requests.Session()
glp.headers.update({"App-Token": GLPI_APP_TOKEN,
                    "Authorization": f"user_token {GLPI_USER_TOKEN}"})
glp.headers["Session-Token"] = glp.get(f"{GLPI}/initSession/",
                                       timeout=30).json()["session_token"]

fleet = glp.get(f"{GLPI}/Computer/", params={"range": "0-999"},
                timeout=30).json()          # page the range for >1000 rows
by_name = {c["name"]: c["id"] for c in fleet}

for d in all_devices():
    body = {"entities_id": 0, "name": d["name"],
            "comment": (f"type={d['type']} brand={d['brand']} model={d['model']} "
                        f"status={d['status']} ip={d['ip_address']} "
                        f"mac={d['mac_address']} (via mibee-steward)")}
    if d["serial_number"]:
        body["serial"] = d["serial_number"]
    cid = by_name.get(d["name"])
    if cid:
        glp.put(f"{GLPI}/Computer/{cid}", json=body, timeout=30)
    else:
        glp.post(f"{GLPI}/Computer/", json=body, timeout=30)

glp.get(f"{GLPI}/killSession/", timeout=30)
```

The example folds the network mapping into `comment` for readability; a production setup attaches IPs properly via `NetworkPort` + `NetworkName` + `IPAddress` child objects and keys the upsert on serial or your own asset number. GLPI 11 ships a redesigned API (`/api.php`) — adapt the auth headers accordingly.

## Prometheus Service Discovery

No script at all for the monitoring direction: Steward's knowledge of which devices run which exporters is exposed as a Prometheus **HTTP service discovery** file at `GET /sd` (public, no auth). The `?kind=node_exporter` view emits only confirmed, directly scrapeable node_exporter endpoints — `host:port` targets with native `__scheme__` / `__metrics_path__` labels, so Prometheus or vmagent needs zero relabel rules:

```yaml
scrape_configs:
  - job_name: node-exporter
    http_sd_configs:
      - url: http://steward:8080/sd?kind=node_exporter
        refresh_interval: 1m
```

Newly confirmed exporters appear on the next refresh — no config edits. The Assets → **Export & Integrations** tab shows this view live (with filters and a copyable URL) and is where detected-but-unconfirmed exporters get promoted. See the [API reference](api.md#get-sdkindnode_exporter) for the full label set and the default mixed view.

## Automation Examples

Ready-made examples live under [`deploy/integrations/`](https://github.com/Mi-Bee-Studio/MiBeeSteward/tree/main/deploy/integrations):

- **n8n**, `n8n/mibee-device-alerts.json`: an importable workflow that receives the generic-webhook payload, filters `device_lost`, and hands off to your choice of destination node (chat, ticketing, …).
- **Home Assistant**, `homeassistant/mibee-device-webhook.yaml`: a `webhook` trigger automation that pushes a persistent notification when a device is lost, plus a `rest_command` for triggering MiBee scans from HA.

The pattern is the same everywhere: create a `webhook` channel pointing at your tool's inbound URL, bind a notification rule to it, and consume `metadata.event_type` for routing.
