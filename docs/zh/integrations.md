# 生态集成

MiBee Steward 专注于设备发现与资产管理，同时为周边可观测生态提供官方桥梁：面向其导出指标的 Grafana 面板、原生 Prometheus HTTP 服务发现、面向团队常用聊天平台的通知渠道、面向 CMDB / 监控系统（NetBox、Zabbix、GLPI）的资产同步教程，以及面向自动化工具的 webhook 示例。

## Grafana

MiBee 在 `/metrics` 暴露 Prometheus 指标（Prometheus 抓取配置与内置告警规则见[部署指南](deployment.md)）。仓库在 [`deploy/grafana/`](https://github.com/Mi-Bee-Studio/MiBeeSteward/tree/main/deploy/grafana) 下附带五张开箱即用的面板：

| 面板 | 内容 |
|---|---|
| `mibee-overview` | 总览：设备状态分布、扫描运行、心跳结果、API 请求率、数据库大小 |
| `mibee-devices` | 设备面：在线/离线数量、在线率、类型分布、各 agent 上报时延 |
| `mibee-heartbeat` | 心跳健康：结果速率、失败占比、按探测方式的 p50/p95 时延 |
| `mibee-probes` | 拨测：按目标的 up/down 状态、成功率、探测耗时、证书剩余天数 |
| `mibee-scanner` | 扫描活动：运行速率、耗时分位数、发现主机数、扫描表增长 |

### 通过 provisioning 导入（推荐）

将整个 `deploy/grafana/` 目录挂载进 Grafana：

```yaml
# docker-compose.yml 片段
volumes:
  - ./deploy/grafana/provisioning/datasources:/etc/grafana/provisioning/datasources:ro
  - ./deploy/grafana/provisioning/dashboards:/etc/grafana/provisioning/dashboards:ro
  - ./deploy/grafana/dashboards:/var/lib/grafana/dashboards:ro
```

内置的 datasource provisioning 假定 Prometheus 位于 `http://prometheus:9090`，若不同请编辑 `deploy/grafana/provisioning/datasources/prometheus.yml`。启动后面板出现在 `MiBee` 目录。

### 手动导入

Grafana → Dashboards → Import → 粘贴 JSON 文件内容 → 选择 Prometheus 数据源。

## 通知渠道

通知规则（事件 → 渠道，见 [Web UI](web-ui.md) → 设置 → 通知）支持六种渠道类型：

| 类型 | 配置字段 | 鉴权 |
|---|---|---|
| `webhook` | `url`、可选 `headers`、可选 `format`（`raw` \| `alert`，默认 `raw`）、可选 `source`（仅 alert 格式） | 自定义请求头（如接收方 token） |
| `email` | SMTP `host`/`port`/`username`/`password`、`from`、`to` | SMTP 认证 |
| `feishu` | `url`、可选 `secret` | 飞书自定义机器人 HMAC 签名（在机器人上开启"签名校验"并粘贴密钥） |
| `wecom` | `url` | 无（webhook URL 即凭证，请按密钥对待） |
| `telegram` | `bot_token`、`chat_id` | Bot API token |
| `discord` | `url`、可选 `username` | 无（webhook URL 即凭证） |

四个聊天平台渠道是"格式化 webhook"：MiBee 会把事件转换成平台的消息格式（标题 + 详情的文本消息）。若需要结构化 JSON，请使用通用 `webhook` 类型。它有两种载荷格式：

**`raw`（默认）** —— Steward 自身载荷结构，保持不变：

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

**`alert`** —— 面向外部告警中心的通用告警信封（去重、冷却、静默、升级、分发均交由接收方完成）：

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

信封语义：

- `type` 即变更事件类型（`device_lost`、`device_recovered`、`device_added`、`device_changed`、`speaks_with_new`、`listen_port_added`）、拨测存活事件对（某（目标 × 视角）轨道连续 3 次失败判定 `probe_failed`，此后首次成功发出 `probe_recovered`，`tags.vantage` 标明轨道）或采集器存活事件对（`last_report_at` 陈旧超过 10 分钟判定 `agent_offline`，其下一次上报发出 `agent_recovered`），或质量劣化段事件对（`quality_degraded` / `quality_recovered`，#720——带归因的 15 分钟窗下降，`resolved` 与其他恢复事件一样配对）；测试发送为 `type: "test"`。
- `severity` 按固定映射：`device_lost`、`probe_failed`、`agent_offline`、`quality_degraded` → `error`；恢复（`*_recovered`，含 `quality_recovered`）与新增 → `info`；身份变更、新会话、新监听端口 → `warning`。Steward 永不发出 `critical` —— 升级是接收方告警中心的职责。
- `*_recovered` 事件 `resolved` 为 `true`，且与其解决的原始事件携带**相同的 `dedup_key`**（键的类型段取触发事件，如 `device_recovered` → 键 `…/device_lost/<ref>`），接收方可据此做 firing/resolved 配对（与 Alertmanager 的 groupKey 配对同构）。
- `source_ref` 是设备的稳定标识（MAC，缺失时依次回退 IP、名称）；`dedup_key` 为 `<source>/<type>/<source_ref>` —— 接收方直接拿它做冷却/去重，即可获得稳定的按设备窗口。
- `source` 默认 `mibee-steward`，可按渠道覆盖（多个 Steward 实例汇入同一接收方时用于区分）。

这是一个刻意保持通用的契约：Steward 不为任何接收方做特判。任何能摄取 `{type, severity, title, body, dedup_key, resolved}` JSON 的告警中心都可以对接——例如自部署的 [MiBeeBell](https://github.com/Mi-Bee-Studio/MiBeeBell)：在 Bell 注册一个 `default_source: mibee-steward` 的摄取 token，把渠道 URL 指向 `http://<bell>:9080/api/ingest/webhook/<token>`、格式选 `alert`，Steward 事件即经 Bell 的去抖/冷却/静默管道流向 Bell 的渠道（企微/钉钉/飞书/Telegram/SMTP……）。

每个渠道在 UI（设置 → 通知 → 渠道行）都有**测试发送**按钮，绑定规则前先用它验证连通性。

## 导出中心：一键文件导出（全生态）

资产 → **导出与集成** 把整份资产清单（按共享筛选：状态 / 网段 / 搜索）渲染为各生态可直接导入的文件。所有产物由同一个**网络隔离**的快照实时生成：封闭模式下受限用户只能导出自己被授权网段的数据；下载与确认需要 `dashboard:manage`（管理员角色）。每张卡片都有预览，"复制全文"输出的永远是完整文件（预览仅截断显示）。

API 形态（同样可供脚本调用，见下方 n8n 示例）：

- `GET /api/v1/exports/formats` — 产物目录（id / 名称 / 分类 / 格式元数据）。
- `GET /api/v1/exports/artifacts/{id}?format=…&status=&network_id=&search=…` — 渲染一个产物。
- 兼容路由保留：`/exports/ssh-config`、`/exports/zabbix`（`?version=6.0|7.0&monitored=1`）、`/exports/netbox`（`?format=csv|json`）。

| 分类 | 产物 (id) | 格式 | 导入位置 / 用法 |
|---|---|---|---|
| 持续集成源 | `prometheus-http-sd` | http_sd JSON | `http_sd_configs` 指向本端点或公共 `/sd`；目标自带 `__scheme__`/`__metrics_path__`，无需 relabel |
| | `prometheus-file-sd` | file_sd YAML | 离线场景放进 `file_sd_configs.files` 轮询的文件 |
| | `netdata-targets` | YAML / txt | Netdata 内置 Prometheus 端点（`:19999/metrics`）的抓取目标 |
| | `alerting-rules` | rules YAML | Prometheus `rule_files`；告警经 Alertmanager 路由（Steward 只生成文件，不运行告警栈） |
| 监控 | `zabbix` | zabbix_export JSON | 数据采集 → 主机 → 导入；`version=6.0`（默认，数值字符串枚举、根键 `groups`）或 `7.0`（命名枚举、根键 `host_groups`、`monitored_by`）；默认 DISABLED 导入，`monitored=1` 反转 |
| | `librenms` | CSV / add_device JSON | JSON 数组逐个 `POST /api/v0/devices`（LibreNMS API token） |
| | `checkmk` | CSV | Setup → Hosts → Import（交互式映射列；hostname + ipaddress 是关键列） |
| | `uptime-kuma` | backup JSON | Settings → Backup 导入（每设备一个 ping 监控 + 每个已确认 exporter 一个 http 监控；请对照你的 Kuma 版本导出格式核对键名） |
| IPAM | `netbox` | CSV / JSON | Data → IP Addresses → Import；JSON 可直接 POST `/api/ipam/ip-addresses/`（前缀取所属网段 CIDR，IPv4 /32、IPv6 /128 兜底） |
| | `nautobot` | CSV / JSON | `/api/ipam/ip-addresses/`（同 NetBox 惯例） |
| | `phpipam` | CSV | Administration → Import → IP addresses（`section`/`ip_addr`/`hostname`…） |
| | `teemip` | CSV | iTop / TeemIP CSV 导入（交互式映射列） |
| 资产管理 | `snipe-it` | CSV | Snipe-IT 导入器（交互式映射列；`asset_tag` 缺省为 `STEW-<id>`） |
| | `glpi` | CSV / JSON | 资产 → 计算机 → 从文件导入 |
| | `inventory` | CSV / JSON | 通用清单（含网段名 / CIDR / site / 生命周期 / 负责人） |
| 配置备份 | `ssh-config` | ssh_config | 每设备一个 Host 块（端口来自探测；User 取自关联 SSH 凭据的**用户名**——密钥永不出库） |
| | `oxidized` | router.db | Oxidized csv source（`hostname:ip:…:group`；凭据列留空，input/model 在 Oxidized 侧配置） |
| | `rancid` | router.db | RANCID `hostname;type;status;state` |
| 拓扑 | `mermaid-topology` | Mermaid | 粘贴进任何 Mermaid 渲染器；网段子图 + 已发现的链路边 |
| | `drawio-topology` | draw.io XML | diagrams.net 直接打开；每网段一列，链路为正交边 |
| 自动化 | `generic-json` | JSON / NDJSON | n8n / webhook / 任意脚本的通用喂料（见下） |
| | `ansible-inventory` | YAML / INI | `ansible -i inventory.yml all -m ping`；按网段分组，别名稳定 |
| | `consul` | 服务定义 JSON | `{"service": …}` 数组，注册进 Consul catalog |
| | `eureka` | NDJSON | 每行一个 Eureka 注册文档（`POST /eureka/apps/{app}` 的 body） |

**n8n / webhook 通用喂料**：n8n 的 HTTP Request 节点直接 GET 本 API（Header `Authorization: Bearer <token>`，每次运行先登录，见下一节的登录细节）；`format=ndjson` 返回每行一个设备对象，适合流式消费：

```http
GET {STEWARD}/api/v1/exports/artifacts/generic-json?format=json
Authorization: Bearer <token>
```

> **边界**：以上全部是**导出物**——Steward 不内建告警、看板、状态页或注册中心，只产出可导入的文件/载荷；运行侧永远属于目标系统。

## 资产同步：NetBox、Zabbix、GLPI

Steward 负责**发现与识别**；CMDB 与监控系统负责生命周期管理和告警。本节演示的同步方向是 Steward → 目标系统：一个小型定时脚本从 Steward REST API 拉取资产清单，upsert 进目标系统。反方向同样可行——`POST /api/v1/devices` 手工建资产，`POST /api/v1/scanner/add-devices` 把扫描结果导入为资产。

> **无脚本路径**：资产 → **导出与集成** 可以在 UI 上直接生成面向全部生态的导入文件（Zabbix / NetBox / GLPI / Checkmk / LibreNMS / Snipe-IT / Ansible / phpIPAM…，完整目录见下一节"导出中心"），带实时预览与状态/网段/搜索过滤，并提供 Prometheus 服务发现托管（目标预览、可复制 URL、检出 exporter 一键确认）。需要定时调度、自定义字段映射或反向同步时，再用下面的脚本路径。

无论目标是哪个系统，Steward 侧的做法都一样：

1. `POST /api/v1/auth/login`，body `{"username", "password"}` → `{"token"}`（JWT，以 `Authorization: Bearer <token>` 发送）。令牌有效期由 `auth.token_expiry` 决定（默认 24h，生产常见 1h），因此**每次运行登录一次**——登录接口限 10 次/分，全 API 限 600 次/分/IP，对分页循环都绰绰有余。
2. `GET /api/v1/devices?limit=100&offset=N` 分页遍历资产；响应封套为 `{devices, total, limit, offset}`（页大小钳制到 100）。过滤参数与 UI 一致：`status`、`type`、`network_id`、`tag_id`、`lifecycle_state`……
3. 一次性导出的替代方案：`GET /api/v1/devices/export?format=json|csv`（同样的过滤参数；默认 `csv`）。

公共拉取助手（Python 3.9+，`requests`）：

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

值得映射的字段（完整设备对象见 [API 参考](api.md)）：

| Steward 字段 | 含义 | NetBox | Zabbix | GLPI |
|---|---|---|---|---|
| `name` | 设备名称 | `dns_name`（IPAM）/ 设备名 | `host` / 显示 `name` | `Computer.name` |
| `type` | `pc`/`server`/`switch`/… | 设备角色（手动） | 主机组 / inventory type | 类型（下拉） |
| `brand`、`model` | 厂商 / 型号 | 设备类型 | inventory `hardware` | 制造商 / 产品 |
| `ip_address` | 主 IP | IPAM 地址 | agent 接口 `ip` | NetworkPort → IPAddress |
| `mac_address` | 主 MAC | 接口 MAC | inventory `macaddress_a` | NetworkPort `mac` |
| `serial_number` | 序列号 | 设备 `serial` | inventory `serialno_a` | `Computer.serial` |
| `location` | 自由文本 | site / rack | inventory `location` | `Location` |
| `network_name` | 逻辑网段 | site / tenant | 主机组 | `Location` |
| `detected_services` | `ssh,http,…` | — | — | comment |
| `status` | `online`/`offline` | —（在线状态归监控） | —（在线状态归监控） | —（生命周期归属） |

> **按哪个键 upsert？** 稳定标识优于显示名：目标系统存了 MAC / 序列号就优先用它们；下方示例为简洁起见按 name/IP 匹配。

### NetBox

幂等 IPAM 同步——每台设备一个 IP 地址，按主机地址 upsert。先在 NetBox → 用户资料 → API tokens 建一个 API token：

```python
NETBOX = "http://192.0.2.20"
NB_TOKEN = "CHANGE_THIS"

nb = requests.Session()
nb.headers.update({"Authorization": f"Token {NB_TOKEN}"})

for d in all_devices():
    if not d["ip_address"]:
        continue
    body = {
        # NetBox 要求带掩码长度；按你的地址规划调整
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

要做到 CMDB 级同步（设备类型、角色、站点、接口），先建好这些父对象，设备按 MAC 做键，并给脚本管辖的行打上 tag 或自定义字段（`mibee` 来源标记），保证清理逻辑永不触碰手工维护的资产。

### Zabbix

JSON-RPC 走 `api_jsonrpc.php`。适用于 6.0–7.x；Zabbix 6.4+ 登录字段写作 `username`（≤ 6.2 为 `user`），Zabbix 7.2+ 还可用预签发的 API token 以 `Authorization: Bearer` 头替代 `user.login`。先按名称查目标主机组，脚本不依赖具体安装环境：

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
              "dns": "", "port": "10050"}]   # type 1 = Zabbix agent，按 IP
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
                            "status": 1,           # 仅做资产：保持不监控
                            "inventory_mode": 1,   # 手动模式——API 写入的 inventory 才会保留
                            "inventory": inv}, auth)

zbx("user.logout", [], auth)
```

注意：`host.update` 会**整体替换**接口列表——只有当本脚本是这些主机的唯一写入方时才安全。没有真装 agent 的设备应保持 `status: 1`（不监控），部署了 agent 再切为监控。不要把 Steward 的 `online`/`offline` 同步进 Zabbix——可用性是 Zabbix 自己的职责，两边抢写会破坏触发器逻辑。

### GLPI

GLPI 10 REST API（`apirest.php`）。先启用 API 并添加 API client（设置 → 常规 → API）拿到 `App-Token`；用户级 token 在 我的设置 → API：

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
                timeout=30).json()          # 超过 1000 行时对 range 分页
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

示例为易读把网络映射并入了 `comment`；生产环境应通过 `NetworkPort` + `NetworkName` + `IPAddress` 子对象规范地挂 IP，并按序列号或自有资产编号做 upsert 键。GLPI 11 换用了重新设计的 API（`/api.php`）——请按其要求调整认证头。

## Prometheus 服务发现

监控方向甚至不需要脚本：Steward 对「哪些设备跑着哪些 exporter」的认知以 Prometheus **HTTP 服务发现**文件的形式暴露在 `GET /sd`（公开、免鉴权）。`?kind=node_exporter` 视图只输出已确认、可直接抓取的 node_exporter 端点——`host:port` 目标带原生 `__scheme__` / `__metrics_path__` 标签，Prometheus 或 vmagent 无需任何 relabel 规则：

```yaml
scrape_configs:
  - job_name: node-exporter
    http_sd_configs:
      - url: http://steward:8080/sd?kind=node_exporter
        refresh_interval: 1m
```

扫描新确认的 exporter 会在下次刷新时自动出现——无需改配置。资产 → **导出与集成** 页签可实时预览该视图（带过滤器与可复制 URL），也是把「已检出未确认」的 exporter 提升为已确认的入口。完整标签集与默认混合视图见 [API 参考](api.md#get-sdkindnode_exporter)。

## 自动化示例

现成示例位于 [`deploy/integrations/`](https://github.com/Mi-Bee-Studio/MiBeeSteward/tree/main/deploy/integrations)：

- **n8n**，`n8n/mibee-device-alerts.json`：可导入的工作流，接收通用 webhook 载荷、过滤 `device_lost`，交给任意目标节点（聊天、工单……）。
- **Home Assistant**，`homeassistant/mibee-device-webhook.yaml`：`webhook` 触发器自动化，设备离线时推送持久通知；另含从 HA 触发 MiBee 扫描的 `rest_command`。

模式都一样：创建一个指向你工具入站 URL 的 `webhook` 渠道，绑定通知规则，然后按 `metadata.event_type` 做路由。
