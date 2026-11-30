# 架构总览



## 系统概览



MiBee Steward 是一个设备管理和监控系统，以**单二进制**方式部署。Go 后端（Chi Web 框架 + SQLite）通过 `go:embed` 嵌入 SvelteKit 5 前端。这种零依赖形态意味着 Linux 上一个 `mibee-steward` 二进制文件就是整个技术栈--无需运行时、无需容器、无需边车。



```mermaid

flowchart LR

    Browser["浏览器"] --> Nginx --> ChiRouter["Chi 路由器+中间件"] --> Handler --> Service --> SQLite["SQLite WAL"]

```



典型部署中由反向代理（Nginx）前置，将请求转发给 Chi 路由器；请求依次穿过中间件链、处理器与服务层，最终写入 SQLite。



![Web 界面：网络拓扑](images/topology.webp)



## 分层架构



后端采用分层架构；数据仓储（DeviceRepository / DeviceSystemRepository / AuditRepository）与消费者同包共存于服务层，没有独立的仓储包：



```mermaid

flowchart TB

    Frontend["前端层，SvelteKit SPA (go:embed)"]

    Handler["处理器层，internal/api"]

    Service["服务层，internal/service（含仓储）"]

    Domain["领域层，internal/domain"]

    SQLC["internal/db，sqlc 生成代码"]

    SQLite["SQLite (WAL)"]

    Frontend --> Handler

    Handler --> Service

    Service --> SQLC

    Service --> Domain

    SQLC --> SQLite

```



**领域层（internal/domain）**：业务模型、DTO、常量、能力（RBAC）定义、用于请求追踪的上下文键、类型化错误定义。



**服务层（internal/service）**：业务逻辑、错误处理、scannerv2 扫描引擎、心跳/通知/审计等子系统的仓储。基于构造函数的依赖注入；类型化错误。**章程**：变更型处理器必须走服务层，只读透传处理器可直接用 sqlc。



**处理器层（internal/api）**：HTTP 请求/响应处理、输入验证、审计日志、错误→状态码转换。`routes.go` 注册全部路由（约 40 个处理器文件 / 110+ 端点）与中间件链。



### 请求生命周期



1. HTTP 请求 → Chi 路由器 → 中间件链

2. 中间件：`RequestID → RealIP → Logging → Metrics → Recoverer → CORS → SecurityHeaders → CSRF → RateLimit → Auth/RBAC`（网络范围端点另有 scope 中间件；采集器端点使用 `agent_auth` bearer 认证）

3. 处理器：验证 → 审计日志 → 调用服务

4. 服务 → sqlc → SQLite

5. 响应沿链路返回



### 前端



SvelteKit 5 SPA，通过 `web/embed.go`（`//go:embed all:dist`）嵌入。Tailwind 4 样式，ECharts 图表，`@inlang/paraglide-js` 国际化（中英双语）。基于文件的路由位于 `web/src/routes/`；共享组件位于 `web/src/lib/components/`。



### 数据库



SQLite（`modernc.org/sqlite` 纯 Go 驱动，CGO-free），WAL 模式，主连接池 `MaxOpenConns=16`（`busy_timeout=5000`）。部署由 `data/` 下的一组数据库文件组成：`mibee.db`（主库：资产、扫描、变更、探测目标）、`heartbeat.db`（单连接、批量写，避免高频心跳记录与主库竞争）、`probe_ext.db`（出口回显、路径追踪、分阶段计时、质量预聚合）与 `probe_history.db`（两条只追加的探测序列 `probe_results` + `vantage_hostnet`；应用连接在每个池连接上自动 ATTACH 并以 TEMP VIEW + INSTEAD OF 触发器遮蔽同名表，查询无需改动，大表及其索引移出主文件；启动时一次性把主库旧数据迁出）。sqlc 从 `db/queries/*.sql` 生成类型安全的 Go 代码。默认路径：`./data/mibee.db`。**模式仅在首次建库时应用**：嵌入的 `schema.sql` 是唯一 DDL 来源，首次创建数据库时整体应用并以 `PRAGMA user_version` 盖章；版本不符的已有库启动即拒并给出指引，不做原地升级。切勿直接编辑 `internal/db/*.go`--修改 SQL 后重新生成。


## 扫描引擎 v2



扫描器采用**插件式五层架构**，将检测与持久化解耦。新增协议只需注册一个分类器 + 一个处理器--无需改动编排层或持久化层。



```mermaid

flowchart TD

    P1["① 探测 (Probe)"]

    P2["② 分类 (Classifier)"]

    P3["③ 服务处理 (ServiceHandler)"]

    P4["④ 持久化 (Persistence)"]

    P5["⑤ 编排 (Orchestrator)"]

    P5 -->|"gather"| P1

    P5 -->|"classify"| P2

    P5 -->|"dispatch"| P3

    P1 -->|"Evidence"| P2

    P2 -->|"ServiceIdentity"| P3

    P3 -->|"写入"| P4

```



- **① 探测 (Probe)**：主动（TCP/SNMP/RTSP/ONVIF/HTTP-metrics）+ 被动（eBPF TC 观测器，位于 `WITH_EBPF` 构建标签之后）→ 产出 Evidence（port_open / banner / snmp / …）。

- **② 分类 (Classifier)**：每协议一个，对 Evidence 的纯函数 → 融合成 ServiceIdentity（ssh/http/rtsp/onvif/prometheus/node_exporter/snmp/camera），带置信度。

- **③ 服务处理 (ServiceHandler)**：按服务定制，实现 `GenerateHeartbeat()` / `Collect()` / `EnrichDevice()`。共注册 29 个服务处理器（其中 8 个为 TLS 包装服务的证书采集器）。

- **④ 持久化 (Persistence)**：Repository 接口 → SQLite，记录 evidence / services / 设备更新 / 心跳。

- **⑤ 编排 (Orchestrator)**：声明式 gather → classify → dispatch，级联触发带环保护（最大深度 5）。



典型级联：http → 探测 `/metrics` → prometheus → node_exporter → 解析 CPU/内存/内核 → 补充设备字段。



### 探测源分类



| 类别 | 来源 | 所需条件 | 产出 |

|---|---|---|---|

| 主动 | ICMP ping | 网络可达性 | echo/reply、RTT |

| 主动 | TCP 端口扫描 | 目标 IP + 端口 | port_open、banner 文本 |

| 主动 | SNMP Get（8 标量 OID） | UDP/161、community/凭据 | sysDescr、sysObjectID 等系统信息（v1/v2c + v3 USM） |

| 主动 | RTSP OPTIONS | RTSP 端口（554/8554） | rtsp_banner、Server 头 |

| 主动 | ONVIF SOAP 探测 | TCP 单播（已发现端口/80/8080） | onvif_response、设备元数据 |

| 主动 | HTTP 探测 | HTTP/HTTPS 端口 | Server 头、/metrics 可用性 |

| 主动 | TLS 证书链 | TLS 端口 | 完整证书链 |

| 主动 | mDNS / SSDP / rDNS / SMB | UDP 5353/1900、DNS、TCP 139/445 | 服务名、主机名、IP→MAC 补充 |

| 主动 | ARP 缓存 | 本地 `/proc/net/arp` | IP→MAC 映射（同子网） |

| 主动 | LLDP-MIB / CDP-MIB / Bridge-MIB / Q-BRIDGE-MIB / STP-MIB / IF-MIB | 支持 SNMP 的交换机 | 邻居关系、MAC→端口、VLAN、STP 角色、端口名 |

| 被动（主机本地） | arp_cache / multicast / router_arp | 本地主机（`scanner.discovery.enabled` 开启） | 内核 ARP 差分、mDNS/SSDP 监听、路由器 ARP 表 |

| 被动（eBPF） | eBPF TCX 观测器 | 内核 ≥6.6、`WITH_EBPF` 构建标签 | ONVIF/WS-Discovery 多播 + TCP 魔术字节（置信度 0.6） |

| 路由器驻留 Tier-1 | dhcp_leases | 仅在网关上运行（默认关闭） | dnsmasq 租约表 |

| 路由器驻留 Tier-1 | conntrack | 仅在网关上运行（默认关闭） | `/proc/net/nf_conntrack` 活跃流 |

| 路由器驻留 Tier-1 | hostapd | 仅在网关上运行（默认关闭） | Wi-Fi 客户端关联 |

| 路由器驻留 Tier-1 | dns_log | 仅在网关上运行（默认关闭） | dnsmasq 查询日志 |



被动源（eBPF + 主机本地）默认关闭；路由器驻留 Tier-1 源仅在二进制直接部署于网关时才可运行，默认关闭需手动启用。详见[设备发现与识别](discovery.md)。



### 开箱即用的服务识别



SSH、HTTP/HTTPS、RTSP、ONVIF、SNMP、Prometheus、node\_exporter、邮件（SMTP/POP3/IMAP）、远程访问（VNC/RDP/Telnet）、目录与文件共享（LDAP/SMB）、DNS、**数据库**（MySQL/PostgreSQL/Redis/MongoDB/MSSQL/Memcached）、TLS 包装服务家族（LDAPS、SMTPS、IMAPS、POP3S、FTPS、IRCS、TelnetS），以及主机级 **camera** 元身份（由 RTSP + ONVIF 证据融合得出，支持从 Server 头 / SNMP sysDescr / 企业 OID / TLS 证书 CN 推断品牌）。



### TLS 证书清点



任何被分类为 TLS 服务的端口（默认端口 443/8443/9443/4443 + 知名 TLS 包装端口 465/636/989/990/992/993/994/995 + 分类器识别的任意端口）都通过 `probe.CollectCertChain` 采集完整证书链并写入 `host_tls_certs`--Subject/Issuer/SAN/有效期/签名/密钥/指纹 + PEM，链中每张证书一行。通过 `GET /api/v1/devices/{id}/certificates` 对外展示。



### 持久化表（v2 新增）



| 表 | 内容 |

|---|---|

| `service_evidence` | 原始探测观测（受采样控制） |

| `host_services` | 每主机的已分类服务身份 |

| `host_tls_certs` | 每 `(ip, port)` 的 TLS 证书链，每张证书一行；`not_after` 建索引 |

| `device_neighbors` | LLDP/CDP/Bridge/Q-BRIDGE 探测、LLDP/CDP 原始帧监听（`WITH_LLDP`/`WITH_CDP` 构建，#501）与 WiFi AP 自身关联表（hostapd/iw，#505）的原始邻居关系 |

| `topology_edges` | 物化的设备↔设备拓扑边 |
| `device_sightings` | 地址目击历史（设备, ip, mac, 视角, 来源）：设备在哪被谁看到（#527/#529） |
| `device_network_presence` | 多归属身份层：资产活跃于哪些网络、各自地址（#526） |
| `device_interfaces` | 设备自身 IF-MIB + ipAddrTable 端口清单，含各端口地址（#529） |

生成树事实（#525）：STP-MIB 探针同时把每台网桥的 dot1dStp 视角记入 `scan_attributes.stp`——自身网桥 MAC、全网根桥、`is_root` 布尔值、各端口角色（root/designated/alternate/backup/disabled）。拓扑节点集暴露 `stp_root`，图的根判定优先采用这一采集事实而非任何启发式（见 web-ui.md）。

| `subnets` / `vlans` | 每网络 CIDR/网关、802.1Q VLAN |



设备 upsert 写入既有 `devices` 表；心跳配置写入 `heartbeat_configs`；SNMPv3/SSH 凭据（AES-256-GCM 加密）写入 `snmp_credentials` / `ssh_credentials`；设备配置备份版本写入 `device_configs`。



## 设备身份与持久化



### MAC 优先身份



设备首先按 **MAC 地址**去重（漫游设备跨网络保持单一资产），无 MAC 时退回 `(ip_address, network_id)` 复合键：



- 两个不同 LAN 上的相同私网 IP → **两个不同设备**（按 `network_id` 分区）。
- 相同 MAC、不同 IP（跨子网移动）→ **单一资产**。
- `(ip_address, network_id)` 复合唯一索引支撑此分区逻辑。

**多归属身份与网络在场（#526）**：来自非主网网络的资产上报不再触发行漂移——只要它在其他网络仍持有新鲜在场行（24 小时窗口），本次上报只更新该网的 `device_network_presence`（每 (设备, 网络) 一行，记录它在那个网的地址）；设备行保持单一图节点、锚定主网。这终结了双归属路由器的乒乓（过去两边 agent 的上报按扫描节拍反复搬行）。真正的搬家——其余在场行全部过期——才会搬迁设备行，且漫游现在随迁 `network_id`（过去永远滞后，持续喂 reconcile 漂移计数器）。拓扑节点集暴露各节点的在场 `networks`，图上"哪台设备互联了这两个网段"由采集事实回答。

**接口清单（#529）**：IF-MIB 与 ipAddrTable 采集把设备自身的每个端口记入 `device_interfaces`——序号、名称、描述、MAC、链路速率，以及每个端口应答的 IPv4（单一 `devices.ip_address` 列表达不了的细节）。`GET /devices/{id}/interfaces` 供详情页面板；消失的端口保留冻结的 last-seen 行（历史而非删除）。agent-rs 同步采集。

**路由表边（#528）**：ipRouteTable 采集每条非直连路由（目的 CIDR + 下一跳 + 出口 ifIndex + 协议）；下一跳可解析为已知设备的路由物化 `topology_edges` 行（路由器 → 下一跳，via `route-table`，目的子网记入 metadata——同跳多条路由取更具体的子网）。拓扑图将这些边与邻居派生边并集渲染，多跳互联成为采集事实。直连路由跳过：直连子网事实已由接口清单与按网在场承载。

**目击历史与视角溯源（#527）**：设备桥每次落库记录一条 `device_sightings`——在哪里（ip/mac/网络）、经哪个视角（空 = 本中心，否则为上报 agent id）、来自哪个来源（scan / 被动）。相同组合只刷新（last_seen + see_count），变化则追加；`GET /devices/{id}/sightings?vantage=` 是漫游/搬家考古数据源。邻居行同样携带上报方 `agent_id`。

**MAC 键目击（#522）**：只见证 L2 在场而没有 IP 的来源（LLDP/CDP chassis 帧、NDP 包）现在纯粹按 MAC 锚定设备行。此类行持有 `#anchor:<mac>` 占位 IP——按构造唯一（复合唯一索引允许每个网络多条，与 `#park:` 哨兵同一策略），且不被任何 IP 查询命中——直到某次扫描或 ARP 目击带来真实地址；MAC 优先身份随即将锚定行并入识别行。身份解析从不把无位置信息的上报（空 IP 或占位 IP）当作漂移目标或槽位接管，chassis 重复目击绝不会清空已知地址。

**本地锚点（#522）**：扫描中心自身的设备行在接线时与每次扫描后从操作系统获取各接口 MAC（`AnchorLocalInterfaces`）。自扫描永远学不到它们——发往本机地址的 ARP 走内核回环捷径，线上根本没有帧——而没有锚点时，所有 MAC 键邻居边（LLDP/CDP 帧监听器、hostapd AP→STA 边）因找不到本地设备行而被静默丢弃。


**MAC 位标记**（仅观测）：`mac_is_locally_administered`（U/L 位）和 `mac_is_multicast`（I/G 位）以中性事实标记记录在 `scan_attributes` 中。两者都不改变设备身份。



**OUI 厂商推断**：OUI 加载器（`internal/service/scannerv2/vendor/`）按**最长前缀匹配**解析 MAC 到 IEEE 注册厂商，跨三档注册表：MA-S（/36）→ MA-M（/28）→ MA-L（/24）。结果记为 `scan_attributes.oui_prefix` + `oui_vendor`（NIC 芯片厂商），与 `vendor`（设备自报品牌，经 SNMP/HTTP/TLS）**分开**。开箱即用：内嵌精简 CC-BY-SA 厂商表；完整 IEEE 数据集可通过 `scripts/fetch-oui.sh` 可选下载（`scanner.oui_path`）。



### 单写者漏斗（v0.2.0）



所有设备写入经由 `runner.applyDeviceBridge`--单一写入者并发模型，防止并发探测处理器之间的竞态条件（并行扫描结束后顺序执行桥接）。与 MAC 优先身份一起于 v0.2.0 落地。



### 设备替换检测



当扫描发现 MAC 与已有记录匹配但关键属性差异显著（如不同 IP 范围、不同服务）的设备时，系统检测到**替换**事件：IP 持有者胜出，旧 MAC 行标记为离线，差异写入 `change_log`。



### 网络对账漂移任务



`internal/service/scannerv2/reconcile` 提供网络对账任务（`scanner.reconcile_interval`，默认 1h）：定期对账网络范围内设备的 CIDR 归属，仅做**检测与呈现**（detect-and-surface，`mibee_network_mismatches` 指标），不自动修改设备记录。



### 变化检测引擎



中心对每次扫描与已知设备状态做差分，产生事件写入 `change_log`：



| 事件 | 触发条件 |

|---|---|

| `device_added` | 扫描中发现新设备 |

| `device_changed` | 被追踪字段不同（type、brand、MAC、端口、服务、scan\_attributes）。逐字段比较，`scan_attributes` 归一化（剥离易变键、规范 key 顺序），纯时间戳刷新不触发虚假事件。`after_data` = 变更后完整设备快照。 |

| `device_lost` | 连续 `lostThreshold`（2）次扫描未出现。grace period 防止单次扫描抖动误报。 |

| `device_recovered` | 此前判定丢失的设备重新出现。与 `device_lost` 共享 liveness 冷却桶（防抖）。 |

| `device_config_changed` | 配置备份 sweep 拉到的 running-config 与上一版本哈希不同（见下节）。 |



事件查询：`GET /api/v1/changes`，SSE 推送：`GET /api/v1/changes/watch`，Prometheus 计数器：`mibee_changes_total{type}`。



存活噪声控制：在线/离线判定采样进 `device_liveness` 时间序列（位于心跳存储），而不是每次翻转都发一条 `device_changed`--登记保持鲜活的同时不淹没真实变更。



### 设备配置备份



`internal/service/scannerv2/configbackup` 运行按需启用的 sweep（`scanner.config_backup`，默认 6h）：选取绑定了 SSH 凭据的路由器/交换机/防火墙设备，经 SSH 拉取 running-config（厂商命令矩阵；host-key TOFU），与上一版本计算 unified diff（`internal/configdiff`），仅内容变化时记录新的 `device_configs` 版本--并向上面的变化检测管线发出 `device_config_changed`。SSH 凭据存于 `ssh_credentials`，与 SNMPv3 口令共用 AES-256-GCM master-key 加密。



### 拨测（探测目标）



`internal/service/probetarget` 对显式配置的**外部**端点（公开 HTTPS 站点、托管 TLS 端口）按目标自身间隔探测（10s tick 重读目标--CRUD 免重启生效；到期时间从 `last_run_at` 恢复；并发由 `probe.max_concurrency` 约束，默认 8，此前是硬编码 8）。http/tcp/icmp 模块复用心跳探测器；tls（与 https）调用 `CollectCertChain`，内网证书链清点因此延伸到互联网主机。表：`probe_targets` / `probe_results` / `probe_tls_certs`；指标 `mibee_probe_*`。

围绕该引擎生长出三个子系统（#603–#610）：

- **按模块选项执行器（#605）**：目标可携带选项 JSON 块。无选项目标继续走共享的传统探测器（语义逐位不变）；带选项的 http/tcp 目标走选项感知执行器（`executor_options.go`：方法、精确期望状态码、1 MiB 封顶的正文关键字匹配 contains/not_contains/regex、`ignore_tls_errors` 显式豁免；tcp 发送载荷 + banner 期望），新 `dns` 模块（`executor_dns.go`：A/AAAA/CNAME/TXT、经 PreferGo UDP 解析器指定 `host[:port]` 解析器、A/AAAA 上 `expected_ips` 交集判定）。选项在 CRUD 时按模块校验（不属于该模块的字段直接拒绝，而非静默忽略），且刻意不含凭据--它原样走无密钥的 agent 命令通道。
- **按能力过滤的调度器（#604）**：vantage 调度器按每个 agent 声明的 `supported_modules` 能力过滤其计划（随上报 meta 进入 `agent_status.supported_modules`）。未声明能力的旧 agent（≤0.1.x）按 `{icmp, http, tls}` 假定并扣留 tcp/dns 计划、打一次性升级提示--0.2.0 之前的 agent 收到 tcp 计划只会以「unknown module」失败（一个真实 bug），调度器在它们升级前先挡住。
- **出口质量（#608）**：`QualityService` 从 `probe.quality` 配置种入公共拨测点系统矩阵（`source=system`、vantage `all` 的行；关闭即挂起，配置变更刷新行，配置删项连历史一起删行，UI 删掉的行重启后重种），并在滑动窗口上做读时分析：各视角成功率与 p50 聚合、跨视角目标隔离（处处失败归咎目标，从网络判定中剔除；需 >1 个上报视角），然后走确定性判定链 `egress_down > dns_fault > upstream_resolver > degraded > ok`。双公共解析器的 DNS 差分、免 DNS 的直连 IP TCP 腿、204 端点、以及只作参照的国际组（不进主判定--跨境波动是独立信号，不是出口故障）全部来自配置，无一硬编码。由 `GET /api/v1/probe-quality` 提供；1 分钟循环刷新 `mibee_probe_egress_verdict` / `mibee_probe_quality_score` gauge（只出指标，刻意不做通知联动）。
- **自动生成 sweep（#606）**：`AutogenService`（启动时 + 每 `probe.autogen.sweep_interval_minutes`，默认 15 分钟）把各设备的 detected_services 服务身份对账成绑定目标（`source=auto`）：http/https 服务生成 http 目标，其余 TCP 服务生成纯端口探测，vantage 优先设备所在网络的 agent。服务离开扫描即挂起目标（保留历史），回归即复活；手工目标永不触碰；总量受 `max_targets`（默认 100）封顶。默认关闭。

存储侧由模式第 8 代承载（#609）：`probe_targets` 新增 `options`（JSON）、`device_id`（可选设备绑定；删除设备时解绑--auto 目标停用，manual/system 继续运行）、`source`（`manual|auto|system`）与 `dns` 模块 CHECK；`agent_status` 新增 `supported_modules`。一如既往模式仅首次建库--跨代升级 = 备份 → 新库 → 重扫。



## 心跳与状态



`HeartbeatService` 在后台 goroutine 中以 30 秒计时器运行：



| 配置键 | 默认值 | 说明 |

|---|---|---|

| `heartbeat.default_interval` | 30 | 设备检查间隔（秒） |

| `heartbeat.tick_interval_seconds` | 30 | 探测循环节拍（秒） |

| `heartbeat.timeout` | 5 | 探测超时（秒） |

| `heartbeat.offline_threshold` | 5 | 连续失败 N 次判定离线 |

| `heartbeat.offline_backoff_ticks` | 10 | 离线设备每 N 个 tick 才探测一次（30s ticker 下约 5 分钟），避免对不会响应的设备持续写入超时记录。恢复扫描立即清除失败计数，不延迟恢复。0 禁用退避。 |



结果保留由 `retention.heartbeat_results_days` 控制（默认 7 天；`heartbeat.retention_days` 为旧键回退）。



**服务生命周期**：`NewRouter() → HeartbeatService.Start() → goroutine → 信号等待 → 优雅关闭`。



## 分布式模型



MiBee Steward 支持中心 + 采集器部署：**中心**（`cmd/server`）汇聚多个**采集器**（Rust `agent-rs/` workspace）的设备数据，每个采集器部署在不同的局域网段。详见[分布式部署](distributed.md)，实现报告见 [agent-rs.md](agent-rs.md)。



```mermaid

flowchart LR

    subgraph Center["中心 (cmd/server)"]

        API["API + SPA"]

        Registry["设备注册表"]

        Change["变化检测"]

        CenterDB["SQLite"]

    end

    subgraph Agent["采集器 (agent-rs mibee-agent)"]

        Engine["scannerv2 引擎"]

        Reporter["上报器"]

        Poller["命令轮询器"]

        Scheduler["调度器"]

        AgentDB["迷你 SQLite"]

    end

    Reporter -->|"上报 (HTTPS + Bearer)"| API

    API -->|"命令 (轮询/确认)"| Poller

    Engine --> Reporter

    Engine --> AgentDB

    Scheduler --> Engine

    API --> Registry

    Registry --> Change

    Registry --> CenterDB

```



| 角色 | 二进制 | 职责 |

|---|---|---|

| **中心** | `cmd/server` | 汇聚枢纽：API、SPA、设备注册表、变化检测、心跳、接收上报、采集器管理 |

| **采集器** | `agent-rs/`（Rust） | 轻量扫描器：本地运行同源 scannerv2 发现引擎逻辑（网关形态上报被动发现）、上报结果、轮询命令。Go 采集器（`cmd/agent`）已于 2026-10-09 退役——对比见 [agent-rs.md](agent-rs.md) |



**拉取模型**--采集器发起所有连接（适配 NAT 后部署）：



1. **上报**（`POST /api/v1/agents/report`）：批量 HostReport，MAC 优先合并。

2. **命令轮询**（`GET /api/v1/agents/commands`，令牌即身份）：每 60 秒；ack/complete 各自独立调用。

3. **断线补报**：失败批次存内存（上限 100 批），恢复后按序补报；终结性 4xx 直接丢弃。



**反熵**：采集器上报携带 `X-Network-State-Hash`（存活设备集合身份/分类字段的 SHA-256 哈希），中心据此检测漂移。哈希命中时跳过设备桥（仅刷新租约）——但带一个治愈兜底（#612）：报文携带服务而中心行的服务列已被清空的主机会在快路径上就地补桥，否则一次中心侧清空（历史上来自被动空字段上报）在哈希"无变化"的判定下永远无法再落地。**被动批次**（`origin: "passive"`，采集器两次扫描之间的发现扫）只断言存活/身份：设备桥保留 `open_ports`/`detected_services`/prometheus 地址，不用空观测覆写——而真正没观测到服务的主动扫描仍会清掉过期服务。另有一条慢速后台巡检为早于设备行写入的 `host_services` 行回填 `device_uuid`。**租约 TTL**：采集器令牌绑定 `network_id` + `agent_id`；租约 TTL 丢失检测（默认 5 分钟），吊销为软删除（`revoked_at`）。



## 可观测性



**指标**：`/metrics`--标准 Prometheus 端点。Counter、Gauge、Histogram 覆盖系统指标。



**服务发现**：`/sd`--HTTP SD 端点，用于 Prometheus 抓取配置和设备系统自动发现（`metrics_enabled=true`）。



**仪表板代理**：`/api/v1/dashboard/query`--对 Prometheus 的只读代理。



**保留清除器**（`internal/service/scannerv2/cleanup/`）：定期裁剪高频详情表。批量删除（默认 5000 行）避免长时间持有 SQLite 写锁。启动时 + 每 `sweep_interval_hours`（默认 6）执行一次。**资产归档引擎**（`internal/service/archive/`，#663）取代了旧的静默设备物理清扫：扫描发现的设备离线超过阈值（每设备覆写 > 全局 `archive.offline_days`，默认 7 天；无 MAC 设备 24 小时快速通道）后移入档案——盖 `archived_at`、完整保留历史、每次转换写入 `asset_archive_events`。归档设备连续在线超过 `archive.restore_online_minutes`（默认 60）自动恢复；短暂上线只记 `online_blip` 事件。双 pin（`force_active`/`force_archive`）压过一切，周期模式学习器（#664）豁免按稳定周期回归的设备。仅存的设备行删除是漂移孤儿重复行收割——重复行不是资产，归档它只会造出幽灵。



| 表 | 默认保留 |

|---|---|

| `heartbeat_results` | 7 天 |

| `scan_results` | 30 天 |

| `scan_task_runs` | 30 天 |

| `service_evidence` | 14 天 |

| `host_services` | 30 天 |

| `host_tls_certs` | 30 天 |

| `change_log` | 30 天 |

| `device_neighbors` | 90 天 |

| `device_liveness` | 7 天 |

| `notification_log` | 30 天 |

| `audit_logs` | 90 天 |



## 后台任务一览



`NewRouter()` 启动的常驻 goroutine（优雅关闭时按依赖序停止）：



| 任务 | 周期 | 职责 |

|---|---|---|

| 心跳探测循环 | 30s tick | 轮询到期设备，写判决 |

| 令牌黑名单清理 | 定期 | 清理过期 JWT 黑名单 |

| v2 扫描调度器 | cron | 按 `scan_tasks` 触发扫描 + 失联 run 清扫 |

| 租约清扫器（LeaseSweeper） | 60s | 采集器网络的租约过期 → `device_lost` |

| 保留清除器 | 6h | 上表的批量裁剪 |

| 配置备份 sweep | 6h（可配） | SSH 拉取 running-config → `device_configs` 版本 |

| 拨测引擎 | 10s tick | 到期的外网拨测 → `probe_results` |

| 拨测计划下发 tick | 10s tick | 按能力过滤的 vantage 计划 → agent 命令通道（指纹去重） |

| 出口质量指标循环 | 1 分钟 | 窗口分析 → `mibee_probe_egress_verdict` / `mibee_probe_quality_score` gauge |

| 拨测自动生成 sweep | 15 分钟（可配） | 发现的服务 → 设备绑定 `source=auto` 目标（挂起/复活生命周期） |

| 通知规则引擎 | 事件驱动 | 变更事件 → 匹配规则 → 分发队列 |

| 通知分发器 | 3 workers | 规则引擎 → 通道（邮件/webhook 等）派发 |

| 设备指标刷新（UpdateDeviceMetrics） | 定期 | `/metrics` 的设备 gauge |

| 变更 Watcher | 事件驱动 | `change_log` → SSE 推送 |



## 安全模型



- **JWT 认证**：cookie + Bearer 双模式。`auth.jwt_secret` 生产环境必须更改（≥32 字符，启动强校验）。`auth.token_expiry` 默认 24h。

- **TOTP 两步验证**（可选）：`/api/v1/auth/2fa/{verify,setup,enable,disable,status}`。

- **RBAC**：基于能力的能力集模型（admin / operator / viewer 三档，`user` 为 viewer 旧别名），中间件链中实现。

- **网络范围授权（network grants）**：基于 `internal/authz`（scopeql + scoperesolver）实现按用户的网络作用域隔离，限制用户仅能访问被授权的网络。

- **机密存储**：SNMPv3 USM 口令与 SSH 凭据在 SQLite 中以 AES-256-GCM 加密（`security.master_key`，32 字节，仅驻内存；首个凭据创建前可选）。

- **CSRF**：跨站请求伪造保护中间件。

- **采集器令牌**：SHA-256 哈希的不透明 bearer 令牌，存储在 `agent_tokens`。明文仅创建时返回一次；仅存哈希。绑定 `network_id` + `agent_id`。

- **审计日志**：通过中间件记录请求级审计轨迹。

- **安全头**：`SecurityHeaders` 中间件设置。

