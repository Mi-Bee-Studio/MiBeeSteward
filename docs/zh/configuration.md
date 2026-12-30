# 配置参考

MiBee Steward 使用 YAML 配置文件，支持环境变量覆盖。本文档涵盖所有可用的配置选项。

## 配置结构

配置分为 15 个主要部分：

- **服务器**（`server`）：HTTP 服务器设置与可信代理
- **数据库**（`database`）：数据库配置（SQLite）
- **认证**（`auth`）：JWT 和 cookie 设置
- **CORS**（`cors`）：跨域资源共享
- **心跳**（`heartbeat`）：设备监控设置
- **扫描器**（`scanner`）：网络扫描器引擎（v2）
- **保留期**（`retention`）：数据生命周期与清理
- **速率限制**（`rate_limit`）：全局请求节流
- **Prometheus**（`prometheus`）：指标收集
- **仪表板**（`dashboard`）：仪表板数据源配置
- **存储**（`storage`）：文件上传设置
- **日志**（`log`）：日志输出配置
- **网络**（`network`）：本实例的网络身份与 CIDR
- **中心**（`center`）：分布式代理模式（上报目标中心）
- **安全**（`security`）：主密钥与凭证加密

## 配置加载优先级

配置值按以下顺序加载（后面的值会覆盖前面的值）：

1. **YAML 配置文件**：基础配置从 `-config` 标志指向的文件加载（未指定时默认 `configs/config.example.yaml`；生产部署通常将其复制为 `config.yaml` 后传入）
2. **环境变量**：`MIBEE_*` 前缀的变量覆盖 YAML 值

任何设置为 `0`（或对应类型的零值）的键表示**使用默认值**，而**不是**"无限制"或"永久保留"。

## 环境变量覆盖模式

环境变量使用以下模式覆盖配置值：

- 前缀：`MIBEE_`
- 部分和键：转换为大写，用下划线替换点号
- 示例：`server.port` → `MIBEE_SERVER_PORT`

## 1. 服务器配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `server.port` | int | 8080 | HTTP 监听端口 |
| `server.demo_mode` | bool | false | 在**空库**上种子虚构演示资产(2 网络 + ~20 台 TEST-NET 设备 + 模拟活动);非空库不受影响。也可用 `-demo` 标志开启。生产环境务必保持关闭，数据是刻意虚构的。 |
| `server.host` | string | "0.0.0.0" | 绑定地址（0.0.0.0 = 所有接口） |
| `server.read_timeout` | duration | "15s" | 读取完整请求（头+体）的最长时间 |
| `server.write_timeout` | duration | "5m" | 响应生命周期上限。**必须超过最慢的同步端点**（POST `/scanner/scan`）。若配置过低会自动上调至 `scanner.default_timeout×2+30s`，确保同步扫描永不被截断。 |
| `server.idle_timeout` | duration | "120s" | keep-alive 空闲超时 |
| `server.trusted_proxies` | []string | [] | 可信代理 CIDR 列表。仅当 TCP 对端在此列表中时，`X-Forwarded-For` 头才会被信任--否则使用 TCP 对端地址作为客户端 IP。空列表 = 信任无代理（直接暴露时安全）。部署在 nginx 后方时，设为代理的源地址范围。 |
| `server.frame_ancestors` | []string | [] | 允许以 iframe 嵌入 Web UI 的额外 CSP `frame-ancestors` 来源。NAS 桌面就是这样打开应用的：飞牛 fnOS 在 NAS 自身来源（通常与本应用不同端口）的 iframe 窗口中打开应用。空 = 不可被嵌入（`X-Frame-Options: DENY`）。字面量 `{host}` 会按请求替换为请求主机名（去掉端口），因此 `["http://{host}:*", "https://{host}:*"]` 无需硬编码 NAS 地址即可允许本机任意端口。每项必须是单个 CSP 来源（不含空格或分号）。 |
| `server.unix_socket` | string | "" | 在该 Unix domain socket 上再开一个 HTTP 监听。供飞牛统一网关使用：NAS 校验桌面登录态后把请求转发到这里，并通过 `X-Trim-*` 头带上已验证用户；这些头**只**在该监听器上被信任。TCP 监听器保持不变（正常 JWT 登录）。空 = 不启用 socket 监听。 |
| `server.public_url` | string | "" | 本应用对外可达的基础 URL（`https://steward.example.com`），用于飞牛桌面 SSO 跳转这类绝对自身地址。部署在反向代理 / TLS 终结后方时设置它--这也是 HTTPS 飞牛桌面能嵌入本应用的前提（http iframe 会被混合内容拦截）。必须是绝对的 http(s) URL。空 = 从请求推导。 |

**环境变量：**
- `MIBEE_SERVER_PORT`
- `MIBEE_SERVER_HOST`
- `MIBEE_SERVER_READ_TIMEOUT`、`MIBEE_SERVER_WRITE_TIMEOUT`、`MIBEE_SERVER_IDLE_TIMEOUT`
- `MIBEE_SERVER_TRUSTED_PROXIES`（逗号分隔的可信代理列表）
- `MIBEE_SERVER_FRAME_ANCESTORS`（逗号分隔的 CSP frame-ancestors 来源）
- `MIBEE_SERVER_UNIX_SOCKET`
- `MIBEE_SERVER_PUBLIC_URL`

**示例：**
```yaml
server:
  port: 8080
  host: "0.0.0.0"
  read_timeout: "15s"
  write_timeout: "5m"     # 若对同步扫描过低会自动上调
  idle_timeout: "120s"
  trusted_proxies:
    - "172.16.0.0/12"
  # 允许 NAS 桌面（本机任意端口）嵌入 UI：
  frame_ancestors: ["http://{host}:*", "https://{host}:*"]

# 环境变量覆盖
export MIBEE_SERVER_PORT=3000
export MIBEE_SERVER_HOST="192.168.1.100"
```

## 2. 数据库配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `database.sqlite.path` | string | "./data/mibee.db" | SQLite 数据库文件路径 |

**环境变量：**
- `MIBEE_DATABASE_SQLITE_PATH`

**示例：**
```yaml
database:
  sqlite:
    path: "./data/mibee.db"
```

## 3. 认证配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `auth.jwt_secret` | string | 无（必填） | JWT 签名密钥。**必填**：空值、长度不足 32 字符，或使用 `CHANGE_THIS...`、`change-me-in-production`、`your-strong-jwt-secret-here` 等公开模板占位值，都会导致启动失败。 |
| `auth.token_expiry` | string | "24h" | JWT 令牌有效期 |
| `auth.initial_admin_password` | string | `""` | 引导用管理员凭据。**留空（默认）= 首启浏览器设置**：admin 以无密码状态播种，登录页会直接显示「创建管理员密码」表单（`GET /auth/setup-status` → `POST /auth/setup`，按生效密码策略校验、一次性）。非空值则为临时凭据，首次登录强制改密。 |
| `auth.cookie_domain` | string | "" | Cookie 域名（空表示当前域名） |
| `auth.cookie_secure` | bool | false | HTTPS 专用 cookie 时设置为 true |
| `auth.cookie_same_site` | string | "strict" | Cookie 同站策略："strict" 或 "lax" |
| `auth.cookie_max_age` | duration | *(回退 `auth.token_expiry`，再 86400)* | 认证 cookie 有效期。未设置时沿用 `auth.token_expiry`，仍未设置则为 86400 秒（24h）。 |
| `auth.password_policy.min_length` | int | 8 | 密码最小长度(注册/改密/重置路径生效)。 |
| `auth.password_policy.require_uppercase` | bool | false | 要求至少一个大写字母。 |
| `auth.password_policy.require_lowercase` | bool | false | 要求至少一个小写字母。 |
| `auth.password_policy.require_digit` | bool | false | 要求至少一个数字。 |
| `auth.password_policy.require_special` | bool | false | 要求至少一个特殊字符。 |
| `auth.lockout.max_failed_attempts` | int | 5 | 连续登录失败多少次后锁定账户。 |
| `auth.lockout.lock_minutes` | int | 30 | 锁定时长(分钟)。锁过期会重置失败计数。 |

> **密码策略与锁定阈值支持网页端修改**：管理界面「设置 → 安全」（`GET/PUT /api/v1/settings/auth`）把覆盖值写入 `system_settings` 表，优先级 **数据库覆盖 > 本配置文件 > 内置默认**，对下一次密码校验/登录即生效、无需重启。表中的默认值仅作未配置时的兜底。默认策略只校验长度（min 8），字符类别要求全部可选--强制多类别对家用场景过重；需要时网页端勾选或在此显式配置 `require_*: true` 均可。另见首启行为：`auth.initial_admin_password` 留空（安装器默认）时 admin 以无密码状态播种，登录页轮询公共端点 `GET /auth/setup-status` 检测到后直接渲染「创建管理员密码」表单（`POST /auth/setup`，按生效策略校验、一次性窗口；此间登录尝试返回 409 `setup_required`），无需从安装输出里抄临时密码。非空值则为临时引导凭据（不校验策略），首次登录在浏览器强制改密（服务端闸门）。

**环境变量：**
- `MIBEE_AUTH_JWT_SECRET`
- `MIBEE_AUTH_TOKEN_EXPIRY`
- `MIBEE_AUTH_INITIAL_ADMIN_PASSWORD`
- `MIBEE_AUTH_COOKIE_DOMAIN`
- `MIBEE_AUTH_COOKIE_SECURE`
- `MIBEE_AUTH_COOKIE_SAME_SITE`
- `MIBEE_AUTH_COOKIE_MAX_AGE`

**示例：**
```yaml
auth:
  jwt_secret: "your-strong-jwt-secret-here"
  token_expiry: "24h"
  initial_admin_password: "secure_admin_password"
  cookie_domain: "example.com"
  cookie_secure: true
  cookie_same_site: "strict"

# 环境变量覆盖
export MIBEE_AUTH_JWT_SECRET="super-secret-key"
export MIBEE_AUTH_COOKIE_SECURE=true
```

### RBAC 配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `rbac.scope_default` | string | "open" | 网络范围模式。`open` = 所有用户可访问所有网络；`closed` = 用户只能访问被明确授权的网络（通过 [API 参考](api.md) 中的网络授权端点管理）。管理员在两种模式下均可访问全部网络。 |

## 4. CORS 配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `cors.allowed_origins` | []string | 无默认 | 允许跨域请求的源列表。未设置/为空 = 不放行任何跨域请求（仅同源可访问）。启动时对包含 localhost/127.0.0.1 的源打印警告。 |

**环境变量：**
- `MIBEE_CORS_ALLOWED_ORIGINS`

**示例：**
```yaml
cors:
  allowed_origins:
    - "http://localhost:5173"
    - "http://localhost:8080"
    - "https://yourdomain.com"

# 环境变量覆盖
export MIBEE_CORS_ALLOWED_ORIGINS="https://example.com,https://app.example.com"
```

## 5. 心跳配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `heartbeat.default_interval` | int | 30 | 默认设备检查间隔（秒） |
| `heartbeat.tick_interval_seconds` | int | 30 | 心跳调度器 tick 之间的间隔（秒）。控制探测循环的触发频率。与 `default_interval` 解耦，可独立调节调度器速率。 |
| `heartbeat.timeout` | int | 5 | 设备探测超时（秒） |
| `heartbeat.retention_days` | int | *(无内建默认)* | 旧版直通键：仅当 `retention.heartbeat_results_days` 未设置时生效（有效默认 7 天；`configs/config.example.yaml` 出厂为 30）。 |
| `heartbeat.offline_threshold` | int | 5 | 连续探测失败多少次后将设备状态置为 `offline`（默认 30s 间隔下 5 次 ≈ 2.5 分钟）。 |
| `heartbeat.offline_backoff_ticks` | int | 10 | 离线设备每 N 个 tick 探测一次而非每 tick（30s ticker 下 N=10 约 5 分钟一次）。避免对不会响应的设备持续写入超时记录。扫描恢复设备时会立即清除失败计数，因此退避不会延迟恢复检测。0 禁用退避。 |

**环境变量：**
- `MIBEE_HEARTBEAT_DEFAULT_INTERVAL`
- `MIBEE_HEARTBEAT_TICK_INTERVAL_SECONDS`
- `MIBEE_HEARTBEAT_TIMEOUT`
- `MIBEE_HEARTBEAT_RETENTION_DAYS`
- `MIBEE_HEARTBEAT_OFFLINE_THRESHOLD`
- `MIBEE_HEARTBEAT_OFFLINE_BACKOFF_TICKS`

**示例：**
```yaml
heartbeat:
  default_interval: 30
  tick_interval_seconds: 30
  timeout: 5
  retention_days: 30
  offline_threshold: 5
  offline_backoff_ticks: 10

# 环境变量覆盖
export MIBEE_HEARTBEAT_DEFAULT_INTERVAL=60
export MIBEE_HEARTBEAT_TIMEOUT=10
```

## 6. Prometheus 配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `prometheus.enabled` | bool |，| **当前未使用**：`/metrics` 端点始终挂载，与此开关无关。 |
| `prometheus.metrics_path` | string |，| **当前未使用**：指标路径硬编码为 `/metrics`，此键无效。 |

**环境变量：**
- `MIBEE_PROMETHEUS_ENABLED`（无效--见上表）
- `MIBEE_PROMETHEUS_METRICS_PATH`（无效--见上表）

**示例：**
```yaml
prometheus:
  enabled: true
  metrics_path: "/metrics"

# 环境变量覆盖
# （MIBEE_PROMETHEUS_METRICS_PATH 无效：指标路径硬编码为 /metrics）
```

## 7. 仪表板配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `dashboard.data_source_type` | string | "prometheus" | 数据源："prometheus" |
| `dashboard.prometheus_url` | string | "http://localhost:9090" | Prometheus 服务器 URL |

**环境变量：**
- `MIBEE_DASHBOARD_DATA_SOURCE_TYPE`
- `MIBEE_DASHBOARD_PROMETHEUS_URL`

**示例：**
```yaml
dashboard:
  data_source_type: "prometheus"
  prometheus_url: "http://localhost:9090"
```

## 8. 存储配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `storage.upload_path` | string | "./data/uploads" | 文件上传目录 |
| `storage.max_file_size` | int64 | 104857600 | 最大上传大小（字节，默认：100MB） |

**环境变量：**
- `MIBEE_STORAGE_UPLOAD_PATH`
- `MIBEE_STORAGE_MAX_FILE_SIZE`

**示例：**
```yaml
storage:
  upload_path: "./data/uploads"
  max_file_size: 104857600

# 环境变量覆盖
export MIBEE_STORAGE_UPLOAD_PATH="/var/lib/mibee/uploads"
export MIBEE_STORAGE_MAX_FILE_SIZE=209715200  # 200MB
```

## 9. 日志配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `log.level` | string | "info" | 日志级别："debug"、"info"、"warn"、"error" |
| `log.format` | string | "text" | 日志格式："text" 或 "json" |

**环境变量：**
- `MIBEE_LOG_LEVEL`
- `MIBEE_LOG_FORMAT`

**示例：**
```yaml
log:
  level: "info"
  format: "text"

# 生产环境配置
log:
  level: "info"
  format: "json"

# 环境变量覆盖
export MIBEE_LOG_LEVEL=debug
export MIBEE_LOG_FORMAT=json
```

## 10. 扫描器配置（v2 引擎）

网络扫描器采用插件式五层架构（探测 → 分类 → 处理器 → 持久化 → 编排）。详见 [架构](architecture.md)。

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.enabled` | bool |，| **当前未使用**（结构体中存在但无处消费）：扫描路由与后台调度器无条件启动。 |
| `scanner.max_concurrent_scans` | int | 3 | 同时运行的顶层扫描数上限（引擎的并发扫描信号量，实际生效）。 |
| `scanner.default_timeout` | int (秒) | 300 | 定时扫描的每主机流水线超时。同时驱动 `write_timeout` 的自动上调。 |
| `scanner.max_concurrent_hosts` | int | 50 | 每主机并行扫描上限 |
| `scanner.allow_reserved_targets` | bool | false | 保留网段扫描目标拒绝(#317)的逃生门:开启后接受环回/未指定/链路本地/组播/广播/240-4 目标(语法仍校验)。仅为合成负载面设置，`cmd/loadgen` 基准面在 127/8。环境变量 `MIBEE_SCANNER_ALLOW_RESERVED_TARGETS`。 |
| `scanner.retention_days` | int |，| 旧版回退：仅当 `retention.scan_results_days` 未设置时生效（再回退 30）。清理由 `retention.sweep_interval_hours`（默认 6h）驱动，并非每日一次。 |
| `scanner.default_cron_expr` | string | "0 */6 * * *" | 新建扫描任务的默认 cron |
| `scanner.engine` | string | "v2" | 引擎选择（仅支持 "v2"；v1 已移除） |
| `scanner.persist_raw_evidence` | bool | false | 将每次探测观测写入 `service_evidence`（数据量大--仅调试时开启） |
| `scanner.lost_threshold` | int | 2 | 连续多少次扫描未在存活集中出现后设备被判定为 lost。心跳侧的对应阈值是 `heartbeat.offline_threshold`（探测失败计数）。 |
| `scanner.per_probe_timeout` | int (秒) | 3 | 单次探测尝试（一次 SNMP Get / TCP 拨号 / HTTP 抓取）的超时（秒）。与 `default_timeout`（整条主机流水线）不同。 |
| `scanner.snmp_community` | string | "public" | 全局 SNMP community 字符串（v1/v2c 扫描使用）。 |
| `scanner.oui_path` | string | "" | IEEE OUI 厂商映射文件路径（MA-L+MA-M+MA-S，由 `scripts/fetch-oui.sh` 生成）。空 = 用内嵌精简 CC-BY-SA 表（开箱即用，覆盖常见厂商）。环境变量覆盖：`MIBEE_SCANNER_OUI_PATH`。 |
| `scanner.fingerprint_path` | string | "" | 指纹 YAML 规则目录（见 `docs/fingerprint-spec.md`）。空 = 用二进制内嵌规则。 |
| `scanner.ebpf.enabled` | bool | false | 启用 eBPF 被动观测器（除非用 `make build-with-ebpf` 构建否则为 no-op） |
| `scanner.ebpf.interfaces` | []string | [] | 挂载 TC 程序的网卡（空 = 所有非环回口） |
| `scanner.pipeline_defaults.*` | various |，| 各阶段开关 + `default_ports`（已扩展含摄像头 + prometheus 端口） |
| `scanner.agent_lease_ttl` | duration | "5m" | 代理管理设备的租约过期时间。代理停止上报后，设备在此时间内被标记为 lost。 |
| `scanner.lease_sweep_interval` | duration | "60s" | 租约清扫器运行间隔。 |
| `scanner.reconcile_interval` | duration | "1h" | 网络归属对账间隔。检测设备 IP 是否漂移到其网络 CIDR 之外。 |

### 配置备份（config_backup）

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.config_backup.enabled` | bool | false | 启用 SSH 配置备份（需 `security.master_key` + 绑定 SSH 凭证） |
| `scanner.config_backup.interval_seconds` | int (秒) | 21600 | 配置备份轮询间隔（秒）。<=0 → 6 小时（21600 秒）。 |
| `scanner.config_backup.timeout_seconds` | int (秒) | 30 | 每台设备的 SSH 超时（秒）。<=0 → 30 秒。 |

### 路由器 ARP 扫描

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.router_arp.routers` | []string | [] | 用于跨子网 ARP 走查的路由器 IP 列表。 |
| `scanner.router_arp.community` | string | *(回退)* | 路由器 SNMP community。为空时回退到 `scanner.snmp_community`（再回退 "public"）。 |
| `scanner.router_arp.timeout` | int (秒) | 4 | 每台路由器的 ARP 走查超时。 |

### 反向 DNS

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.rdns.dns_servers` | []string | [] | 反向 DNS 查询使用的 DNS 服务器。 |
| `scanner.rdns.timeout` | int (秒) | 2 | 反向 DNS 查询超时。 |

### mDNS

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.mdns.unicast_queries` | bool | false | 启用 mDNS 单播查询（用于不响应多播的设备）。 |

### ARP 扫描

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.arp_scan.interface` | string | "" | ARP 扫描使用的网卡接口名。 |

**同步扫描限制**：`POST /scanner/scan` 对 >1024 IP 的目标返回 HTTP 413。更大范围请用异步任务 API（`POST /scanner/tasks` + `/trigger`）。

**示例：**
```yaml
scanner:
  enabled: true
  default_timeout: 300
  max_concurrent_hosts: 50
  retention_days: 30
  default_cron_expr: "0 */6 * * *"
  engine: "v2"
  persist_raw_evidence: false
  lost_threshold: 2
  per_probe_timeout: 3
  snmp_community: "public"
  pipeline_defaults:
    icmp_enabled: true
    snmp_enabled: true
    port_scan_enabled: true
    default_ports: "22,80,443,8080,8443,8000,554,8554,9090,9100,9104,9113,9121,9187,161"
    service_detection_enabled: true
    prometheus_check_enabled: true
    node_exporter_enabled: true
  ebpf:
    enabled: false       # 需 make build-with-ebpf + 内核 ≥5.8 + CAP_BPF
    interfaces: []       # 空 = 所有非环回口
  config_backup:
    enabled: false
    interval_seconds: 21600   # <=0 → 6h
    timeout_seconds: 30
  router_arp:
    routers: []
    community: "public"
    timeout: 4
  rdns:
    dns_servers: []
    timeout: 2
  mdns:
    unicast_queries: false
```

## 可选 AI Copilot 配置（#788）

`copilot.enabled` 默认 **关闭**。关闭时不创建 Provider 客户端、不启动 worker、不产生外网请求。AI 只提供建议：解释既有确定性诊断证据，不能合并/拆分/改名资产，不能执行 SQL/SSH/扫描/webhook，也不能下发配置。

| 配置键 | 默认值 | 用途 |
|---|---:|---|
| `copilot.enabled` | `false` | 总开关；Web 设置可即时覆盖 |
| `copilot.provider.type` | `openai_compatible` | `openai`（云 API）或 `openai_compatible`（本地/私网） |
| `copilot.provider.base_url` | `http://127.0.0.1:11434/v1` | API 基址；HTTP 仅允许 loopback/private/local 主机 |
| `copilot.provider.model` | 空 | 启用时必填 |
| `copilot.provider.api_key` | 空 | 云 API 密钥；建议用 `MIBEE_COPILOT_PROVIDER_API_KEY`，Web UI 从不保存 |
| `copilot.timeout_seconds` | `30` | 排队 + Provider 总 deadline（1–120） |
| `copilot.max_concurrency` | `2` | 同时调用数（1–8） |
| `copilot.max_input_tokens` | `4000` | 规范化脱敏输入 token 上限 |
| `copilot.max_input_bytes` | `24576` | 序列化输入硬上限 |
| `copilot.max_output_tokens` | `800` | Provider 输出上限 |
| `copilot.max_requests_per_day` | `50` | 持久化 UTC 日请求预算 |
| `copilot.max_tokens_per_day` | `50000` | 持久化 UTC 日 token 预算（通用成本护栏） |

首个功能是**诊断证据解释**。服务端只发送 typed allowlist：裁决/分类/置信度、请求内地址别名、计数/活性/时间桶、finding code/severity 与 evidence kind。原始设备名、IP、MAC、主机名、序列号、自由文本 summary/detail、凭据、附件、抓包和完整设备 JSON 绝不外发。提示词、Provider 响应与解释不持久化；审计只记录状态、模型/Provider、耗时、token 计数、截断标志与载荷哈希。Provider 自身的数据保留策略不受 Steward 控制。

Web UI 在**设置 → AI 与隐私**提供无密钥配置。云 API 密钥只能通过 YAML/环境变量提供；本地兼容端点可不带密钥。Provider 故障/超时/额度耗尽只影响解释端点，确定性诊断 API 仍可用。

**Schema v12：** 持久化 Copilot 用量表新增 `copilot_daily_usage`。从 schema v11 升级遵循既定全新建库策略：备份 → 新库 → 重扫；AI 设置与用量计数不随重建迁移。

**Schema v13：** 可信 Identity v1 新增软合并历史、已批准 MAC 别名、中心侧 DHCP/ARP 观测与 `devices.identity_merged_into` 墓碑。从 schema v12 升级同样需要备份 → 新库 → 重扫；治理与观测历史不迁移。

## 拨测（Synthetic Probing）配置

每目标的 interval/timeout 存放在 `probe_targets` 行上（由 UI/API 管理）；本配置块调的是引擎本身及其两个内置子系统--出口质量矩阵（#608）与「发现即拨测」自动生成策略（#606）。

| 键 | 类型 | 默认 | 说明 |
|-----|------|---------|-------------|
| `probe.max_concurrency` | int | 8 | 最大并发探测数（信号量）。取代此前硬编码的 8；0 = 默认值，上限 64。环境变量 `MIBEE_PROBE_MAX_CONCURRENCY`。 |
| `probe.notify_fail_threshold` | int | 3 | 拨测轨道（目标 × 视角）连续失败多少次后向通知管道发出 `probe_failed`。0 = 默认 3，范围 1–10；推荐 300s 周期下默认约 15 分钟内判定。环境变量 `MIBEE_PROBE_NOTIFY_FAIL_THRESHOLD`。 |
| `notify.retry_window_minutes` | int | 30 | 可重试投递失败的有界延迟重投窗口（#633）：接收方短暂不可达时按指数退避持续重入队，窗口到期写最终失败行。0 = 默认 30，负数 = 关闭。仅内存态（进程重启即失效）。环境变量 `MIBEE_NOTIFY_RETRY_WINDOW_MINUTES`。 |
| `agent_fleet.offline_threshold_minutes` | int | 10 | agent 的 `last_report_at` 陈旧多少分钟后发出 `agent_offline`。0 = 默认 10（推荐拨测周期下容忍两个完整静默周期），范围 1–1440。环境变量 `MIBEE_AGENT_FLEET_OFFLINE_THRESHOLD_MINUTES`。 |
| `agent_fleet.min_agent_version` | string | "" | 全舰队最低 agent 语义版本。低于最低版本/dev/未知的 agent 仍可上报并接收升级/回滚命令，但工作类命令（扫描、拨测、唤醒、运维）会被拒绝直到升级。空值关闭门禁；可在 Agents 页面运行时覆盖。环境变量 `MIBEE_AGENT_FLEET_MIN_AGENT_VERSION`。 |
| `agent_fleet.update.desired_version` | string | "" | 收敛器目标 agent 版本，必须与当前生效签名清单版本一致；空值关闭自动收敛。可在 Agents 页面运行时覆盖。环境变量 `MIBEE_AGENT_FLEET_UPDATE_DESIRED_VERSION`。 |
| `agent_fleet.update.batch_size` | int | 1 | 全舰队同时在途的升级/回滚命令上限（1–100）。可在 Agents 页面运行时覆盖。环境变量 `MIBEE_AGENT_FLEET_UPDATE_BATCH_SIZE`。 |
| `agent_fleet.update.auto_converge` | bool | false | 开启 30 秒周期的收敛器，为过旧、在线、具备升级能力的 agent 排队 `agent-update`（需要 `desired_version` 与 `agent_fleet.remote_ops_enabled`）。可在 Agents 页面运行时覆盖。环境变量 `MIBEE_AGENT_FLEET_UPDATE_AUTO_CONVERGE`。 |
| `agent_fleet.update.manifest_url` | string | "" | 可选的上游签名清单 envelope URL；周期性拉取并校验 Ed25519 签名，制品缓存在本地。刷新失败时保留当前生效清单。环境变量 `MIBEE_AGENT_FLEET_UPDATE_MANIFEST_URL`。 |
| `agent_fleet.update.manifest_public_keys` | []string | [] | 允许校验清单的 base64 原始 Ed25519 公钥（环境变量逗号分隔）。发布构建还会注入内置发布公钥。环境变量 `MIBEE_AGENT_FLEET_UPDATE_MANIFEST_PUBLIC_KEYS`。 |
| `agent_fleet.update.cache_dir` | string | "" | 上游清单/制品缓存目录；空值使用 `<db dir>/agent-updates`。环境变量 `MIBEE_AGENT_FLEET_UPDATE_CACHE_DIR`。 |
| `probe.quality.enabled` | bool | true（键缺省=开） | 网络出口质量评估：系统种入的公共拨测点矩阵，从每个视角（中心 + 全部 agent）执行、按网络分析。**键缺失时默认开启**（升级保留的旧配置不再静默失去该特性），只有显式 `enabled: false` 才关闭。运行时开关可在 Web「设置 → 拨测」调整（设置中心覆盖，无需重启）。环境变量 `MIBEE_PROBE_QUALITY_ENABLED`。 |
| `probe.quality.window_minutes` | int | 15 | 分析器回看窗口（5–1440）。环境变量 `MIBEE_PROBE_QUALITY_WINDOW_MINUTES`。 |
| `probe.quality.interval_seconds` | int | 120 | 每个质量目标的种入周期（≥10）。 |
| `probe.quality.http_degraded_ms` | int | 800 | http 腿的 p50 延迟阈值，超出即标记视角降级（叠加在成功率阈值之上）。 |
| `probe.quality.dns_degraded_ms` | int | 300 | dns 腿的同上阈值。 |
| `probe.quality.ok_rate_threshold` | float | 0.9 | 窗口内最低成功率（0..1]。 |
| `probe.quality.loss_pct_threshold` | float | 5 | 突发采样的丢包率阈值（#744），超出即在成功率阈值之外把该视角标记为劣化，对应稳定判定码 `loss_burst`。 |
| `probe.quality.jitter_degraded_ms` | float | 30 | 突发抖动预算（ms，#744，相邻回显 RTT 差分均值），超出即以稳定判定码 `jitter_high` 把该视角标记为劣化。 |
| `probe.quality.groups` | map | 见下 | 拨测点矩阵，`组名 → [{name, module, target, options}]`。保留组 `domestic` 驱动主判定；`international`（及任何其它组名）仅作参照--跨境波动是独立信号，不算出口故障。留空 = 出厂默认：国内组（双公共解析器做 DNS 差分诊断、主流 HTTP 站点、204 端点、免 DNS 的直连 IP TCP 腿）加国际参照组。所有取值均可配置，无一硬编码。icmp 目标的突发指标（`loss_burst` / `jitter_high`）同样参与判定。 |
| `probe.quality.episodes.enabled` | bool | （跟随 quality） | 劣化段检测器开关（#720）。缺省时跟随 `probe.quality.enabled`；显式 false 即关闭。 |
| `probe.quality.episodes.latency_ratio` | float | 2.0 | 轨道窗口 p50 在 `p50 >= max(基线 × ratio, 基线 + min_delta)` 时计为劣化。 |
| `probe.quality.episodes.latency_min_delta_ms` | int | 50 | 延迟劣化的绝对增量下限——3ms 的基线不会"翻倍"成噪音。 |
| `probe.quality.episodes.ok_rate_drop` | float | 0.3 | 窗口成功率在 `成功率 <= 基线 − drop` 时计为劣化（0..1）。 |
| `probe.quality.episodes.min_windows` | int | 2 | 连续劣化的 15 分钟窗数门槛（2 ≈ 持续 30 分钟）。 |
| `probe.quality.episodes.alert_requires_attribution` | bool | true | #716 裁定的落地：无同窗口出口/路径变更可归因的劣化段只记录（界面黄色）不通知。显式 false 允许无归因也通知。 |
| `probe.autogen.enabled` | bool | false | 发现即拨测：从发现的服务自动创建设备绑定目标（`source=auto`）。默认关闭--它会自行写行，必须是有意识的选择（Web「设置 → 拨测」可随时开关，翻转即生效并立即同步一轮；拨测页内网分区的空态也有"一键为已发现服务创建拨测"）。关闭时挂起整个 auto 存量（行与历史保留）。 |
| `probe.autogen.services` | []string | ["http","https"] | 可生成 auto 目标的服务身份（匹配 `host_services.service`）。 |
| `probe.autogen.device_types` | []string | [] | 限定仅这些设备类型生成；留空 = 全部。 |
| `probe.autogen.interval_seconds` | int | 300 | auto 目标的探测间隔（≥10）。 |
| `probe.autogen.max_targets` | int | 100 | 存量上限（1–1000），避免千台设备的 LAN 炸出 3000 个目标。 |
| `probe.autogen.sweep_interval_minutes` | int | 15 | 对账周期：为新服务建目标、为离开扫描的服务挂起目标、回归即复活。手工目标永不触碰。 |
| `probe.autogen.mesh_enabled` | bool | true（键缺省=开） | 站点间 N×N 矩阵（#747）：根据上报的源地址自动生成视角矩阵目标（中心 → 每个 agent、每个 agent → 其它 agent），无需手工接线即有 RTT/丢包/抖动矩阵。缺省即开启，显式 `false` 才关闭。 |
| `probe.egress.enabled` | bool | false | 出口身份记录器（#718）：每到 interval，center 向一组公网回显源（HTTP/STUN/DNS）询问当前出口呈现的公网 IP，对去重后的 IP 做来源 ASN 富化，并把整轮结果存入 `data/probe_ext.db`。只记录——变更本身不通知（#716）。同一份回显源与周期也会下发给声明了 `egress` 能力的 agent：每个视角各自跑轮次并回传（`POST /agents/egress-report`，令牌绑定身份，ASN 由 center 富化）。裸配置默认**关闭**；`configs/config.example.yaml` 以推荐值 `enabled: true` 出厂。运行时开关在 Web「设置 → 拨测」（设置中心覆盖，无需重启——调度器每 tick 合并）。环境变量 `MIBEE_PROBE_EGRESS_ENABLED`。 |
| `probe.egress.interval_seconds` | int | 300 | 采集周期（60–86400）。环境变量 `MIBEE_PROBE_EGRESS_INTERVAL_SECONDS`。 |
| `probe.egress.asn_resolvers` | []string | ["223.5.5.5"] | Team Cymru 来源 ASN TXT 查询所用的 DNS 服务器，按优先级排列。 |
| `probe.egress.sources` | []source | 内置源组 | 回显源；非空即**整体替换**内置多协议源组。条目：`{name, kind: http\|stun\|dns, target}`（http：返回 IP 的 URL；stun：`host:port`；dns：`server\|qname`）。 |
| `probe.trace.categories` | []string | ["external","quality"] | 参与周期性零权限路径追踪（#719）的拨测目标分类。`lan` 保持关闭——内网路径是拓扑页的职责。追踪计划同样随 agent 的拨测计划下发（声明 `trace` 能力的 agent——仅 Linux）：各视角自行追踪并回传，拨测失败时每目标每 10 分钟额外触发一次快照（`trigger=failure`）。 |
| `probe.trace.interval_minutes` | int | 30 | 每目标的基线追踪周期（≥5）。 |
| `probe.trace.max_ttl` | int | 30 | TTL 走查上限（8–64）。中间跳静默的出口需要走完全程：不提前放弃。 |
| `probe.trace.per_hop_ms` | int | 500 | 每跳等待（100–3000）。 |
| `probe.trace.concurrency` | int | 2 | 并发追踪数（≤8）。 |

质量种入语义（启动时执行、幂等；「设置 → 拨测」翻转开关后立即重跑）：开启时--缺失的矩阵行被创建（`source=system`、vantage `all`），漂移的行按配置刷新（module/target/options），被挂起的 system 行**复活**（矩阵由总开关管理，行级停用对 system 目标不生效），配置中已删除的 `source=system` 行连**结果历史**一起删除；关闭时--所有 system 目标挂起（停用、保留历史）。在 UI 里删除的行会在下次重启时重种；要永久移除某目标，请从 `groups` 里删掉它（或关闭 `probe.quality`）。

**受限主机上的资源画像。** 每个拨测子系统都有开关与上限：质量矩阵种入约 10 个 system 目标（120s 周期）；autogen 默认关且有种群上限（`max_targets`，默认 100）；egress 默认关、每周期只对 ≤8 个回声源跑一轮；trace 只覆盖 `external`/`quality` 类目且并发 2。路由级 arm64 板（4×Cortex-A55、4 GB 内存，2026-12 实测）上以 center 为主负载、开满 quality + autogen（约 90 个 auto 目标）+ egress 回合 + 两个 */10 扫描任务 + 约 100 台设备：center 稳态 RSS ≈ 170 MB、平均 CPU ≈ 12%、拨测库落盘 ≈ 85 MB（`probe_ext` + `probe_history`；心跳库与资产库另占约 160 MB）、center 二进制 ≈ 31 MB。512 MB 级盒子建议保持 `autogen`/`egress` 关闭（或调低 `max_targets`）——center 自身基线（HTTP 服务、内嵌 UI、SQLite 页缓存）才是大头，这些开关只带来很小的边际成本。

**示例**（与 `configs/config.example.yaml` 一致）：
```yaml
probe:
  max_concurrency: 8
  quality:
    enabled: true
    window_minutes: 15
    interval_seconds: 120
    http_degraded_ms: 800
    dns_degraded_ms: 300
    ok_rate_threshold: 0.9
    loss_pct_threshold: 5
    jitter_degraded_ms: 30
    groups:
      domestic:
        - {name: quality-dns-ali,    module: dns,  target: www.baidu.com, options: {record: A, resolver: 223.5.5.5}}
        - {name: quality-dns-dnspod, module: dns,  target: www.baidu.com, options: {record: A, resolver: 119.29.29.29}}
        - {name: quality-http-baidu, module: http, target: https://www.baidu.com}
        - {name: quality-http-qq,    module: http, target: https://www.qq.com}
        - {name: quality-http-204,   module: http, target: http://connect.rom.miui.com/generate_204, options: {expected_status: [204]}}
        - {name: quality-tcp-ipdirect, module: tcp, target: 223.5.5.5:53}
      international:
        - {name: quality-dns-cf,         module: dns,  target: www.cloudflare.com, options: {record: A, resolver: 1.1.1.1}}
        - {name: quality-http-google204, module: http, target: http://www.google.com/generate_204, options: {expected_status: [204]}}
  autogen:
    enabled: false
    services: [http, https]
    interval_seconds: 300
    max_targets: 100
    sweep_interval_minutes: 15
    mesh_enabled: true
```

矩阵支撑的判定语义（为什么两个解析器、为什么有直连 IP TCP 腿、为什么国际组只作参照）见[架构 → 拨测](architecture.md)，并由 `GET /api/v1/probe-quality` 呈现。

## 路由器驻留发现源

扫描器除了主动探测外，还可以从路由器驻留源获取设备数据。整个服务由总开关 `scanner.discovery.enabled` 控制（默认关闭）。注意：`trigger_identify` 与 `router_arp`/`arp_cache`/`multicast` 子源在 `configs/config.example.yaml` 中出厂为 true（推荐值）--开箱关闭靠的是总开关，而非各子源自身默认关闭。当宿主机上不存在对应的文件或 socket 时，每个源都是空操作（no-op）。

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `scanner.discovery.enabled` | bool | false | 启用被动发现服务 |
| `scanner.discovery.interval` | int (秒) | 60 | 发现扫描间隔（秒） |
| `scanner.discovery.trigger_identify` | bool | false* | 发现新主机时是否自动触发识别扫描。未设置时零值为 false，但 `configs/config.example.yaml` 出厂/推荐为 true。 |
| `scanner.discovery.router_arp.enabled` | bool | false* | 启用路由器 SNMP ARP 走查源（跨子网覆盖） |
| `scanner.discovery.arp_cache.enabled` | bool | false* | 启用本地 ARP 缓存源（读取 `/proc/net/arp`） |
| `scanner.discovery.multicast.enabled` | bool | false* | 启用 mDNS/SSDP 被动监听源 |
| `scanner.discovery.dhcp_leases.enabled` | bool | false | 读取本机 dnsmasq 的 DHCP 租约文件（`/tmp/dhcp.leases`（OpenWrt）或 `/var/lib/misc/dnsmasq.leases`（Debian）），发现最近获取 IP 的设备。仅支持 dnsmasq，不支持 dhcpd.leases。 |
| `scanner.discovery.conntrack.enabled` | bool | false | 解析内核 conntrack 表（仅 `/proc/net/nf_conntrack`，不调用 `conntrack -L` CLI），发现活跃的 NAT 连接及其内部主机。 |
| `scanner.discovery.hostapd.enabled` | bool | false | 读取 hostapd 控制接口，发现关联到路由器访问点的 Wi-Fi 客户端。 |
| `scanner.discovery.hostapd.interfaces` | []string | [] | hostapd 监听的网卡接口名列表。 |
| `scanner.discovery.dns_log.enabled` | bool | false | 解析 dnsmasq 查询日志（`--log-queries` 输出；仅 dnsmasq，不支持 pihole），按 DNS 活动发现主机。 |
| `scanner.discovery.dns_log.path` | string | "" | DNS 查询日志文件路径。 |
| `scanner.discovery.arp_scan.enabled` | bool | false | 启用主动 ARP who-has 扫描（需 `WITH_ARPSCAN` 构建标签 + `CAP_NET_RAW`）。 |
| `scanner.discovery.lldp_interfaces` | []string | [] | LLDP/CDP 被动帧监听的网卡接口名列表（需 `WITH_LLDP`/`WITH_CDP` 构建标签）。 |

> \* 各子源的 Go 零值为 false，但 `router_arp`/`arp_cache`/`multicast` 在 `configs/config.example.yaml` 中出厂为 true（推荐值）--开箱关闭由总开关 `scanner.discovery.enabled: false` 实现。

**环境变量：**
- `MIBEE_SCANNER_DISCOVERY_DHCP_LEASES_ENABLED`
- `MIBEE_SCANNER_DISCOVERY_CONNTRACK_ENABLED`
- `MIBEE_SCANNER_DISCOVERY_HOSTAPD_ENABLED`
- `MIBEE_SCANNER_DISCOVERY_DNS_LOG_ENABLED`

**示例：**
```yaml
scanner:
  discovery:
    enabled: true
    interval: 60
    trigger_identify: true    # 推荐值：新主机立即获得类型与服务识别
    router_arp:
      enabled: true      # 示例配置推荐值
    arp_cache:
      enabled: true      # 示例配置推荐值
    multicast:
      enabled: true      # 示例配置推荐值
    dhcp_leases:
      enabled: true     # 读取 dnsmasq 租约（/tmp/dhcp.leases 或 /var/lib/misc/dnsmasq.leases）
    conntrack:
      enabled: false    # 解析 /proc/net/nf_conntrack
    hostapd:
      enabled: false    # 读取 hostapd 控制 socket
      interfaces: []
    dns_log:
      enabled: false    # 解析 dnsmasq 查询日志
      path: ""
    arp_scan:
      enabled: false
    lldp_interfaces: []
```

> **注意**：当宿主机上不存在对应的文件或 socket 时，该源静默变为空操作--不记录错误日志，也不产生发现数据。

## 网络配置

标识本实例的网络身份。多实例部署时，每个实例配置不同的 `network.name`，设备会被标记对应的 `network_id` 以避免 IP 冲突。

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `network.name` | string | "default" | 本实例的网络名称。空值自动解析为 "default"。 |
| `network.cidr` | string | "" | 本网络的 CIDR 表示（如 "192.168.1.0/24"）。用于 conntrack 源过滤和网络归属对账。 |
| `network.site` | string | "" | 网络的站点/位置描述（自由文本）。 |

## Center（中心上报）配置

分布式模式的开关：设置 `center.url` 后，本实例作为**代理（agent）**运行并向中心上报扫描结果；留空则为中心/独立模式。

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `center.url` | string | "" | 中心实例的基础 URL（如 "http://192.168.1.102:8080"）。空 = 中心/独立模式（不上报）。 |
| `center.auth_token` | string | "" | 代理的 bearer 令牌（在中心端通过 `POST /api/v1/agents/tokens` 铸造）。代理模式下必填。 |
| `center.report_interval` | duration | "30s" | 缓冲未满时向上游刷新扫描结果的间隔。出错按指数退避重试。 |

**环境变量：**
- `MIBEE_CENTER_URL`
- `MIBEE_CENTER_AUTH_TOKEN`
- `MIBEE_CENTER_REPORT_INTERVAL`

## 安全配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `security.master_key` | string | "" | AES-GCM 主密钥（必须恰好 32 字节）。用于 SNMPv3 和 SSH 凭证的加密存储。空 = 凭证加密禁用（回退到 v1/v2c community 字符串）。agent 模式下该密钥保护 agent 自己的本地 SNMP 凭据库（#241）-- 刻意与中心的密钥相互独立。 |

**示例：**
```yaml
security:
  master_key: "<恰好 32 字节的密钥>"   # 取值后必须恰好 32 字节（AES-256-GCM 密钥）
```

生成主密钥（取 32 个原始字节再编码）：
```bash
head -c 32 /dev/urandom | base64
```

> 注意：`openssl rand -hex 32` 生成的是 64 个十六进制字符（64 字节），**无法**通过恰好 32 字节的校验--不要用它生成主密钥。

## 心跳阈值

心跳子系统使用多个可配置阈值来控制设备何时标记为离线以及何时降低探测频率：

| 阈值 | 键 | 默认值 | 效果 |
|-----------|-----|---------|--------|
| **离线翻转** | `heartbeat.offline_threshold` | 5 | 连续探测失败多少次后设备状态变为 `offline`。 |
| **退避** | `heartbeat.offline_backoff_ticks` | 10 | 设备已离线后，每 N 个 tick 探测一次而非每个 tick。默认 30s ticker 下 N=10 ≈ 每 5 分钟一次。 |
| **Tick** | `heartbeat.tick_interval_seconds` | 30 | 调度器 tick 之间的间隔（心跳循环的心跳）。 |

**恢复机制**：成功的扫描始终会立即清除失败计数--退避永远不会延迟上线主机的恢复检测。

## 同步扫描限制

同步扫描端点（`POST /api/v1/scanner/scan`）有硬性目标限制：

- **最大目标数**：1024 个 IP（展开后的总数，包括单 IP、CIDR 或范围）
- **超出限制**：返回 HTTP 413，错误信息为 `target range too large for synchronous scan (N IPs; max 1024). Use POST /api/v1/scanner/tasks to run asynchronously.`
- **替代方案**：使用异步任务 API--`POST /api/v1/scanner/tasks` 创建任务，然后 `POST /api/v1/scanner/tasks/{id}/trigger` 触发。异步路径无目标数量限制。

## 速率限制配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `rate_limit.global_per_minute` | int | 100（代码默认；示例配置出厂 600） | 每个客户端 IP 每分钟全局最大请求数。适用于所有端点。 |
| `rate_limit.login_per_minute` | int | 10 | 登录/认证端点（`/auth/login`、`/auth/register`）的更严格每分钟限制。 |
| `rate_limit.scan_per_minute` | int | 10 | 扫描触发端点（`/scanner/scan`、`/scanner/tasks/{id}/trigger`）的每分钟限制。 |

**环境变量：**
- `MIBEE_RATE_LIMIT_GLOBAL_PER_MINUTE`
- `MIBEE_RATE_LIMIT_LOGIN_PER_MINUTE`
- `MIBEE_RATE_LIMIT_SCAN_PER_MINUTE`

## 保留期配置

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `retention.heartbeat_results_days` | int | 7 | 心跳结果保留天数 |
| `retention.device_liveness_days` | int | 7（随心跳窗口） | 设备活跃度序列保留天数。未设置时取 `heartbeat_results_days` 的值。 |
| `retention.scan_results_days` | int | 30 | 扫描结果保留天数 |
| `retention.scan_task_runs_days` | int | 30 | 扫描任务运行记录保留天数 |
| `retention.audit_logs_days` | int | 90 | 审计日志保留天数 |
| `retention.notification_log_days` | int | 30 | 通知日志保留天数 |
| `retention.service_evidence_days` | int | 14 | 服务证据保留天数 |
| `retention.change_log_days` | int | 30 | 变更日志保留天数 |
| `retention.device_neighbors_days` | int | 90 | 设备邻居记录保留天数 |
| `retention.device_speaks_days` | int | 30 | 闲置 speaks-with 流量聚合保留天数（#500） |
| `retention.host_services_days` | int | 30 | 主机服务记录保留天数 |
| `retention.host_tls_certs_days` | int | 30 | TLS 证书记录保留天数 |
| `retention.probe_results_days` | int | 30 | 拨测历史结果保留天数（`probe_tls_certs` 不清扫--每目标只存当前证书链） |
| `retention.vantage_hostnet_days` | int | 7 | 各视角本地网络事实（默认路由 + 接口计数）保留天数（#746）。行宽、只读最新样本，故比拨测历史更短 |
| `retention.probe_ext_days` | int | 30 | 出口回显轮次 + 路径采样保留天数（`data/probe_ext.db` 旁路库，#716/#718/#719） |
| `retention.probe_phases_days` | int | 7 | 分阶段计时序列（`probe_phases`）保留天数（同一旁路库，#717）。行率高、仅图表明细 |
| `retention.agent_commands_days` | int | 7 | 终态 agent 命令（`done`/`failed`）保留天数。pending/acknowledged 是排队中的工作，永不清扫；完成时计划 payload 会清空 |
| `retention.sweep_interval_hours` | int | 6 | 清理扫描间隔（小时） |
| `retention.batch_size` | int | 5000 | 每批清理的最大行数 |

## 归档配置（#663、#664）

资产归档引擎**取代**旧的静默设备物理清扫：扫描发现的设备离线超过阈值后
归档（保留完整历史），不再删除。阈值每引擎 tick 从设置中心 overlay 重读，
运行时改动即时生效、无需重启。

| 键 | 类型 | 默认值 | 描述 |
|-----|------|---------|-------------|
| `archive.offline_days` | int | 7 | 设备离线多少天后移入档案。每设备覆写：`devices.archive_offline_days_override`（NULL/0 = 跟随本值）。无 MAC 设备走 24 小时快速通道。 |
| `archive.restore_online_minutes` | int | 60 | 归档设备须**连续**在线多少分钟才自动恢复回资产库。更短的出现只记 `online_blip` 事件并保持归档。 |
| `archive.sweep_interval_seconds` | int | 60 | 归档引擎 tick（秒）。恢复计时器需要比 6h 保留清扫更细的粒度。 |
| `archive.smart.disabled` | bool | false | 退出周期模式学习器（反义命名，Go 零值保持学习器默认开启）。 |
| `archive.smart.min_history_days` | int | 60 | 出现事件历史跨度达到该天数前学习器不信任模式（用户规则：历史不足 2 个月则智能识别不生效）。 |
| `archive.smart.max_threshold_days` | int | 30 | 仅当有效阈值**低于**该天数时学习器才介入（用户规则：阈值到了月级就不该再被智能否决）。 |

双 pin 压过一切：`force_active` 永不自动归档，`force_archive` 永不自动恢复。
手工资产（`scan_source != 'scanner_v2'`）只响应手动归档。

## 流遥测配置（#500）

被动观测器的 speaks-with 通道。原始按端口流永不落库——导出器在存储前把每批样本折叠成设备级聚合（#500 隐私红线）。两台受管设备之间的会话呈现为 `speaks-with` 拓扑边 + 设备流量画像面板；受管设备对首次被观测时发出 `speaks_with_new` 变更事件（绑定通知规则即可获得横向移动告警）。

| 键 | 类型 | 默认 | 说明 |
|-----|------|---------|-------------|
| `scanner.ebpf.flows.export_interval` | int | 30 | flow map 排空间隔（秒） |
| `scanner.ebpf.flows.map_entries` | int | 16384 | LRU flow map 容量，钳制在 [1024, 131072]（默认约 0.5 MiB 内核内存） |

## 监听端口差分配置（#500）

差分本机 LISTEN 表（`/proc/net/tcp{,6}`），本机每出现一个新开监听套接字即发出 `listen_port_added` 变更事件——无需 eBPF、无需特权的资产异常通道。首帧快照只建基线不告警（重启不会重放整个表）。非 Linux 主机降级为一行 warn。

| 键 | 类型 | 默认 | 说明 |
|-----|------|---------|-------------|
| `listen_watch.enabled` | bool | `false` | 开启差分源 |
| `listen_watch.interval` | int | 15 | 差分间隔（秒） |
| `listen_watch.device_ip` | string | `""` | 把事件绑到该设备的 change_log 实体（设备范围规则可匹配）；留空则不绑定 |

## SNMP Trap 接收器配置

入站 SNMP trap 通道（#509）——设备主动说话。`linkDown`/`linkUp` 是拓扑变化信号，`coldStart` 是入网上报，`authenticationFailure` 是安全低语；每条被接受的 trap 以 `snmp_trap` 被动证据行落在源设备上（按 源+trap 类型 每 10 秒一条节流——链路抖动不会刷爆表），`coldStart`/`linkUp` 额外馈入 discovery 漏斗。Inform 请求由监听器自动 ACK；除此之外绝不发包。

| 键 | 类型 | 默认值 | 说明 |
|-----|------|---------|-------------|
| `snmp_trap.enabled` | bool | `false` | 严格显式开启：接收器会打开监听套接字 |
| `snmp_trap.bind` | string | `":162"` | UDP 绑定地址。低于 1024 的端口需要 root 或 `AmbientCapabilities=CAP_NET_BIND_SERVICE`（systemd drop-in）；`":1162"` 可无特权运行——把设备的 trap 目标指向它即可 |
| `snmp_trap.community` | string | `"public"` | trap 必须携带的 v2c community；接收器在节流与入库之前丢弃不匹配包（常数时间比较，计数入 `mibee_snmp_trap_community_drops`） |

运维要点：防火墙只对 trap 来源网段放行该 UDP 端口（到达监听器的包都会被看到）；v3 trap（USM、凭据名引用凭据库）是已设计的后续项——配置面刻意没有 v3 键，避免开启一个空壳。

## 局域网自宣告配置（#729）

`scanner.discovery` 的反方向：本实例在局域网里**宣告自己**，让蜂探 App 的一次扫描直接识别出这是 MiBee 服务（type `steward`），而不是要求手填地址。三件套挂在一个开关下：mDNS 广告 `_mibee-steward._tcp`、公开身份端点 `GET /.well-known/mibee-service`（`{"service":"steward","name","ver","id"}`——无鉴权、恰好四个字段，与 `/health` 同等最小披露口径）、以及在 steward 端口应答共享探测帧 `MIBEE-NVR-DISCv1?`（应答带 `type=steward`）的 UDP 应答器。

默认开：蜂探「扫不到就不出现」（裁定⑨A），宣告即是可见性。某个宣告面启动失败只记一行日志、绝不阻塞启动（损失的只是那一条发现路径）。对外披露刻意最少——稳定实例 ID（`data/instance-id`，首启生成、重启/升级/换 IP 不变；data 目录不可写时降级为进程内临时 ID 并记 warn）、实例名、API 端口。

| 键 | 类型 | 默认值 | 说明 |
|-----|------|---------|-------------|
| `announce.enabled` | bool | `true` | 总开关；`false` 同时注销 well-known HTTP 端点（404） |
| `announce.name` | string | `""` | 宣告的实例名（mDNS + well-known）；留空 = OS 主机名 |
| `announce.mdns` | bool | `true` | `_mibee-steward._tcp` 广告（5353/udp；与 avahi/umdns 共存） |
| `announce.udp` | bool | `true` | UDP 发现应答器（蜂探在组播受限 Wi-Fi 下的兜底路径） |
| `announce.udp_port` | int | `49091` | steward 发现端口（紧邻 NVR 的 49090；登记确认跟踪在 #729） |
| `announce.tls` | bool | `false` | 宣告的协议方案提示——仅当 TLS 终止的反向代理覆盖客户端发现的同一端口时置 true |

取名 `announce`（而非 `discovery`）是为了与 `scanner.discovery` 保持无歧义：那个块是本实例**发现别人**；这个块是**被别人发现**。

## 局域网唤醒（Wake-on-LAN）配置

唤醒动作发送标准魔术包，并观察设备是否在上线窗口内回来。默认关闭。目标 IP 落在中心某个真实 LAN 接口的 on-link 子网时由中心直接发送；否则向该网络绑定的采集器下发 `wake` 命令。发送者从自己的接口表计算定向广播地址，中心不会传任意广播地址。

| 键 | 类型 | 默认值 | 说明 |
|-----|------|---------|-------------|
| `wake.enabled` | bool | `false` | 手动 + 定时唤醒总开关 |
| `wake.default_port` | int | `9` | UDP 目标端口（7 是历史备选） |
| `wake.repeat` | int | `3` | 每次尝试重复发送的魔术包数量（1–10） |
| `wake.cooldown_seconds` | int | `30` | 每设备最小间隔；冷却期内 API 返回 429 |
| `wake.verify_timeout_seconds` | int | `300` | `sent` 在窗口内未观察到上线则转 `timeout` |
| `wake.agent_stale_seconds` | int | `300` | 采集器最后上报超过此值则拒绝入队 |
| `wake.remote.enabled` | bool | `false` | 预留的付费远程唤醒开关（P2P + 手机 App） |
| `wake.remote.provider` | string | `""` | 未来 P2P 提供方的标识 |

验证器只有在“已发送 + 随后观察到上线”后才把设备标为 `verified`。`failed` 表示上次已发送但未观察到上线，**不等于**设备不支持 WoL（BIOS/网卡设置、快速启动、WiFi WoWLAN、VLAN、时序都可能造成同样结果）。v1 不实现 SecureOn，魔术包本身无认证。定时唤醒使用 5 段 cron（或 `@daily`/`@weekly`）与 IANA 时区，发送者解析与手动唤醒一致。

## Docker 配置模板

仓库提供了现成的 Docker Compose 配置模板 [`configs/config.docker.yaml`](../../configs/config.docker.yaml)，预配置了适合容器化部署的路径和网络设置--将其复制为你的起始 `config.yaml`，并为生产环境调整 `auth.jwt_secret` 和 `auth.initial_admin_password`。

## 完整配置示例

```yaml
# 服务器配置
server:
  port: 8080
  host: "0.0.0.0"
  trusted_proxies: []

# 数据库配置
database:
  sqlite:
    path: "./data/mibee.db"

# 认证
auth:
  jwt_secret: "your-strong-jwt-secret-key"
  token_expiry: "24h"
  initial_admin_password: "secure_admin_password"
  cookie_domain: ""
  cookie_secure: false
  cookie_same_site: "strict"

# RBAC
rbac:
  scope_default: "open"

# CORS
cors:
  allowed_origins:
    - "http://localhost:5173"
    - "http://localhost:8080"

# 心跳监控
heartbeat:
  default_interval: 30
  tick_interval_seconds: 30
  timeout: 5
  retention_days: 30
  offline_threshold: 5
  offline_backoff_ticks: 10

# Prometheus 指标
prometheus:
  enabled: true
  metrics_path: "/metrics"

# 仪表板
dashboard:
  data_source_type: "prometheus"
  prometheus_url: "http://localhost:9090"

# 存储
storage:
  upload_path: "./data/uploads"
  max_file_size: 104857600

# 日志
log:
  level: "info"
  format: "text"

# 扫描器（v2）
scanner:
  enabled: true
  default_timeout: 300
  max_concurrent_hosts: 50
  retention_days: 30
  default_cron_expr: "0 */6 * * *"
  engine: "v2"
  persist_raw_evidence: false
  lost_threshold: 2
  snmp_community: "public"
  discovery:
    enabled: false
    interval: 60
    trigger_identify: true    # 推荐值：新主机立即获得类型与服务识别
    dhcp_leases:
      enabled: false
    conntrack:
      enabled: false
    hostapd:
      enabled: false
      interfaces: []
    dns_log:
      enabled: false
      path: ""
    arp_scan:
      enabled: false
    lldp_interfaces: []
  pipeline_defaults:
    icmp_enabled: true
    snmp_enabled: true
    port_scan_enabled: true
    default_ports: "22,80,443,8080,8443,8000,554,8554,9090,9100,9104,9113,9121,9187,161"
    service_detection_enabled: true
    prometheus_check_enabled: true
    node_exporter_enabled: true
  ebpf:
    enabled: false
    interfaces: []
  config_backup:
    enabled: false
    interval_seconds: 21600   # <=0 → 6h
    timeout_seconds: 30
  router_arp:
    routers: []
    community: "public"
    timeout: 4
  rdns:
    dns_servers: []
    timeout: 2
  mdns:
    unicast_queries: false

# 网络
network:
  name: "default"
  cidr: ""
  site: ""

# 安全
security:
  master_key: ""

# 保留期
retention:
  heartbeat_results_days: 7
  scan_results_days: 30
  scan_task_runs_days: 30
  audit_logs_days: 90
  notification_log_days: 30
  service_evidence_days: 14
  change_log_days: 30
  device_neighbors_days: 90
  host_services_days: 30
  host_tls_certs_days: 30
  probe_results_days: 30
  vantage_hostnet_days: 7
  probe_ext_days: 30
  probe_phases_days: 7
  agent_commands_days: 7
  sweep_interval_hours: 6
  batch_size: 5000

# 速率限制
rate_limit:
  global_per_minute: 600
  login_per_minute: 10
  scan_per_minute: 10
```

## 生产环境安全检查清单

在生产环境部署时，请确保正确配置以下安全设置：

### 🔑 关键安全设置

1. **JWT 密钥**：生成强随机密钥：
   ```bash
   openssl rand -base64 32
   ```
   将 `auth.jwt_secret` 设置为此值

2. **管理员密码**：立即更改默认管理员密码

3. **HTTPS 配置**：使用 HTTPS 时设置 `auth.cookie_secure: true`

4. **CORS 源**：仅将 `cors.allowed_origins` 限制为受信任的域名

5. **主密钥**：如需使用 SNMPv3/SSH 凭证加密，生成并配置 `security.master_key`

### 🔒 其他安全考虑

- **文件上传**：监控 `storage.upload_path` 中的未授权文件
- **指标端点**：仅对监控系统限制 `/metrics` 访问权限
- **数据库访问**：确保数据库文件具有适当的文件权限
- **日志安全**：在生产环境中使用 JSON 格式进行结构化日志记录
- **网络安全**：使用防火墙规则限制对非 HTTP 端口的访问
- **可信代理**：部署在反向代理后方时，配置 `server.trusted_proxies`

### 📝 环境变量模板

为生产部署创建 `/etc/default/mibee-steward`：

```bash
# 服务器设置
MIBEE_SERVER_PORT=8080
MIBEE_SERVER_HOST=0.0.0.0
MIBEE_SERVER_TRUSTED_PROXIES=172.16.0.0/12,192.168.0.0/16   # 逗号分隔的可信代理列表

# 数据库
MIBEE_DATABASE_SQLITE_PATH=/opt/mibee-steward/data/mibee.db

# 安全（必须更改这些）
MIBEE_AUTH_JWT_SECRET=your-strong-secret-here
MIBEE_AUTH_INITIAL_ADMIN_PASSWORD=your-secure-password
MIBEE_AUTH_COOKIE_SECURE=true

# 日志
MIBEE_LOG_LEVEL=info
MIBEE_LOG_FORMAT=json

# CORS
MIBEE_CORS_ALLOWED_ORIGINS=https://yourdomain.com
```

### 🔒 设备系统配置

设备系统管理默认启用，关键设置如下：

- **分类**：web_app、database、middleware、custom
- **自动发现**：`metrics_enabled=true` 的系统出现在 `/sd` 端点
- **标签**：自动标签包括 device_name、system_name、category、device_type、location

## 配置验证

应用程序在启动时会验证配置（`internal/config/config.go`）：

**代理模式**（`center.url` 非空）：
- `center.auth_token` 必填（在中心端通过 `POST /api/v1/agents/tokens` 铸造）
- `network.name` 必填（必须与令牌绑定的网络一致）

**中心/独立模式**：
- `auth.jwt_secret` 必填，且长度至少 32 字符
- `auth.jwt_secret` 不得使用已知公开模板占位值（例如 `CHANGE_THIS...`、`change-me-in-production` 或 `your-strong-jwt-secret-here`）。
- `auth.initial_admin_password` 为空时服务器在启动时退出（见 `cmd/server/main.go`）

以下情况仅输出**警告**、不阻止启动：
- `auth.cookie_secure=false`（cookie 会经 HTTP 传输）
- `cors.allowed_origins` 含 localhost/127.0.0.1 源
- `security.master_key` 已设置但长度不是恰好 32 字节

校验失败的配置将阻止应用程序启动，并提供详细的错误消息。
