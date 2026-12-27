# MiBee Steward

[![CI](https://github.com/Mi-Bee-Studio/MiBeeSteward/actions/workflows/ci.yml/badge.svg)](https://github.com/Mi-Bee-Studio/MiBeeSteward/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/mibee-steward.svg)](https://pkg.go.dev/mibee-steward)
[![Go Report Card](https://goreportcard.com/badge/github.com/Mi-Bee-Studio/MiBeeSteward)](https://goreportcard.com/report/github.com/Mi-Bee-Studio/MiBeeSteward)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue)](https://www.gnu.org/licenses/agpl-3.0)
[![Discussions](https://img.shields.io/github/discussions/Mi-Bee-Studio/MiBeeSteward?logo=github&label=Discussions)](https://github.com/Mi-Bee-Studio/MiBeeSteward/discussions)
[![Frontend: SvelteKit 5](https://img.shields.io/badge/Frontend-SvelteKit%205-FF3E00?logo=svelte&logoColor=white)](https://svelte.dev)

[English](README.md) | **中文**

**设备/网络层的资产发现、识别与登记**，面向网络与 IoT 资产的轻量 CMDB。自动发现网络上的设备，通过协议指纹识别品牌/型号，并持续跟踪。单个零依赖二进制；资产状态通过 `/metrics` + `/sd` 流向 Prometheus 生态。告警/可视化有意留给 Alertmanager/Grafana。Go 后端 + SvelteKit 前端。

```mermaid
flowchart LR
    subgraph D["发现"]
        D1["主动探测<br/>ICMP · TCP · SNMP v1/v2c/v3<br/>HTTP · RTSP · ONVIF · mDNS"]
        D2["被动 + 路由器侧<br/>DHCP 租约 · conntrack · ARP<br/>mDNS/SSDP 嗅探 · 可选 eBPF"]
        D3["分布式采集器<br/>远程局域网上报中心"]
    end
    subgraph I["识别"]
        I1["指纹规则库（YAML）<br/>设备类型 · 品牌 · 型号"]
        I2["OUI 厂商（IEEE MA-L/MA-M/MA-S）"]
        I3["TLS 证书链 · L2 拓扑<br/>LLDP / CDP / Bridge / STP"]
    end
    subgraph R["登记与跟踪"]
        R1["CMDB-lite 资产登记<br/>心跳鲜活度"]
        R2["变更检测<br/>新增 / 变更 / 离线 + SSE"]
        R3["配置备份 + diff<br/>外网拨测"]
    end
    subgraph O["出口"]
        O1["/metrics · /sd<br/>Prometheus 生态"]
        O2["Webhook / 邮件<br/>规则驱动的通知"]
    end
    D1 & D2 & D3 --> I
    I1 & I2 & I3 --> R1
    R1 --> R2 & R3
    R1 --> O1
    R2 --> O2
```

![仪表盘](docs/zh/images/dashboard.webp)

![设备资产列表](docs/zh/images/devices.webp)

![网络拓扑](docs/zh/images/topology.webp)

> 完整界面导览见 [Web 界面巡礼](docs/zh/web-ui.md)。

## 功能特性

- **设备管理**：添加、配置并监控网络设备
- **多协议探测**：SNMP **v1/v2c/v3（USM authNoPriv/authPriv，凭据加密存储）**、ICMP、TCP、HTTP 监控
- **设备系统管理**：每台设备可挂载多个已安装系统（含入口 URL），以带分类徽章的卡片网格展示
- **网络扫描器（v2）**：基于插件的 5 层架构（探测 → 分类 → 处理 → 持久化 → 编排），支持级联深度采集。可识别 SSH/HTTP/RTSP/ONVIF/SNMP/Prometheus/node_exporter，并推断设备类型与品牌（例如根据 RTSP+ONVIF 识别为摄像头）。扩展方式：注册一个 Classifier + 一个 Handler 即可接入新协议
- **设备配置备份**：Oxidized/RANCID 式定时 SSH 拉取 `running-config`（厂商命令矩阵、host-key TOFU），版本化存储、两版本 diff、`device_config_changed` 变更事件。按需启用，凭据落库加密。[API 参考](docs/zh/api.md)
- **数据生命周期备份**：内置 `backup` / `verify-backup` / `restore`，覆盖全部 SQLite 库、上传/指纹/实例身份与配置，带 SHA-256、完整性和 schema 清单；支持恢复预演、旧数据保留与跨 schema 保护，不依赖宿主 `sqlite3`。
- **RBAC + 网络作用域**：基于能力的角色模型（admin / operator / viewer）+ 按用户的网络授权；`closed` 模式将租户隔离到各自被授权的网络（MSP 就绪）。
- **MAC 厂商推断**：按最长前缀匹配把每个 MAC 解析到 IEEE 注册厂商（MA-L / MA-M / MA-S），记为 `oui_prefix` + `oui_vendor`（NIC 芯片厂商，与设备自报品牌分开）。内置精简表开箱即用，完整 IEEE 数据集可选下载。
- **TLS 证书清点**：从 TLS 包装的服务（HTTPS、LDAPS、SMTPS、IMAPS、POP3S、FTPS、IRCS、TelnetS）采集完整证书链，含 Subject/Issuer/SAN/有效期/指纹与 PEM，按端口/设备维度保存；设备详情页展示过期状态与信任判定，默认保留 30 天（`host_tls_certs`）。
- **拨测（Synthetic Probing）**：blackbox 风格的外网端点周期探测（http/tls/tcp/icmp 模块），跟踪延迟与状态码；TLS 目标复用证书链采集。以 `mibee_probe_up` / `mibee_probe_cert_expiry_timestamp_seconds` 指标对接 Prometheus 告警，附示例规则。
- **eBPF 被动观测器**：可选的 TC ingress 程序，嗅探 ONVIF WS-Discovery 组播与 TCP 特征字节，作为旁证数据源（构建标签门控；默认构建无此依赖）
- **分布式发现**：在远程局域网部署轻量采集器跨网络发现设备，经 HTTPS + bearer 令牌上报中心，支持断线补报；MAC 优先身份让漫游设备保持单一资产。[分布式指南](docs/zh/distributed.md)
- **变化检测**：每次扫描自动检测设备新增/变更/离线/配置变更，带 grace period 防止抖动误报。可查询历史（`GET /changes`）和实时 SSE 推送（`GET /changes/watch`）。
- **事件通知**：规则驱动地把变更事件（离线/恢复/新增/变更、配置变更）投递到 webhook/邮件渠道，带防抖冷却，不搭 Alertmanager 栈也能收到"设备掉线"邮件。
- **拓扑发现**：Bridge-MIB SNMP 探针遍历交换机转发表，学习 L2 邻接关系（哪个 MAC 在哪个端口后面）。[架构文档](docs/zh/architecture.md#分布式模型)
- **心跳监控**：可配置探测间隔，自动失败检测；存活状态以时间序列保存（在线/离线历史、离线时长、可用率）
- **网络唤醒（Wake-on-LAN）**：设备详情页手动唤醒 + cron 定时唤醒；中心在目标 on-link 时直接发送，否则经采集器快速通道发送；唤醒结果闭环记录（已验证 / 未观察到上线）。远程 P2P + 手机 App 为预留付费能力，本版本仅局域网。
- **Prometheus 集成**：`/metrics` 指标端点用于监控，`/sd` HTTP 服务发现用于自动发现
- **内嵌 Web 界面**：SvelteKit SPA，实时仪表盘、多 LAN 设备筛选、变更历史、采集器管理界面
- **JWT 认证**：TOTP 两步验证、基于能力的 RBAC（admin / operator / viewer + 对象级网络作用域）、机器到机器的采集器令牌认证
- **多语言支持**：中英双语，基于 @inlang/paraglide-js
- **审计日志**：管理操作的完整留痕
- **单二进制部署**：前端通过 go:embed 嵌入

## 技术栈

### 后端
- **Go 1.26+**，使用 Chi v5 Web 框架
- **SQLite**，通过 modernc.org/sqlite 实现（CGO_ENABLED=0，纯 Go）
- **sqlc** 生成类型安全的数据库查询代码
- **koanf/v2** 配置管理
- **JWT 认证**，使用 go-chi/jwtauth

### 前端
- **SvelteKit 5**，基于文件的路由
- **Tailwind 4** 样式
- **ECharts** 数据可视化
- **@inlang/paraglide-js** 国际化

### 基础设施
- **Prometheus 指标**集成
- **Systemd** 服务部署
- **Nginx** 反向代理 + TLS
- **Docker** 容器化支持

## 快速开始

### 开发
```bash
# 克隆仓库
git clone https://github.com/Mi-Bee-Studio/MiBeeSteward.git
cd mibee-steward

# 安装前端依赖
cd web && npm install
cd ..

# 启动开发服务器
make dev
```

### 生产构建
```bash
# 生产构建
make build

# 跨平台编译
make build-all
```

### 重置管理员密码

如果丢失管理员密码，可用 CLI 子命令重置：

```bash
# 交互式（提示输入密码）
./mibee-steward reset-admin-password -config configs/config.yaml

# 非交互式（通过 flag 或环境变量传密码）
./mibee-steward reset-admin-password -config configs/config.yaml -password 'newpass'
MIBEE_RESET_PASSWORD=newpass ./mibee-steward reset-admin-password -config configs/config.yaml
```

查看构建版本：
```bash
./mibee-steward -version
```

### 首次运行
1. 应用会在 `./data/mibee.db` 创建 SQLite 数据库
2. 通过配置中的 `auth.initial_admin_password` 设置强管理员密码（生产环境必需）
3. **重要**：生产环境切勿使用默认或弱密码

## 文档

完整双语手册（中文 + [English](docs/en/introduction.md)）位于 `docs/`：

- [项目概述](docs/zh/introduction.md)，项目概览与功能
- [快速开始](docs/zh/quick-start.md)，五分钟上手
- [系统架构](docs/zh/architecture.md)，系统设计与数据流
- [Web 界面巡礼](docs/zh/web-ui.md)，各界面区域导览与截图
- [API 参考](docs/zh/api.md)，REST API 文档
- [配置参考](docs/zh/configuration.md)，配置参考
- [部署指南](docs/zh/deployment.md)，生产环境部署（systemd / nginx / Docker / OpenWrt）
- [分布式指南](docs/zh/distributed.md)，中心 + 采集器多网络模型
- [生态集成](docs/zh/integrations.md)，Grafana 面板、Prometheus HTTP SD、通知渠道（飞书/企微/Telegram/Discord）、NetBox/Zabbix/GLPI 资产同步、n8n 与 Home Assistant
- [性能基准](docs/zh/benchmark.md)，loadgen 规模压测与 nmap 准确率对比
- [发现指南](docs/zh/discovery.md)，探测源与识别管线
- [产品范围](docs/zh/product-scope.md)，是什么 / 不是什么，定位与边界
- [指纹规范](docs/zh/fingerprint-spec.md)，贡献识别规则（YAML）
- [开发指南](docs/zh/development.md)，贡献与编码规范
- [更新日志](docs/zh/changelog.md)，与根目录 `CHANGELOG.md`（英文）同步维护的中文翻译

## 配置

应用使用 YAML 配置文件，并支持环境变量覆盖。可用选项见 `configs/config.example.yaml`：

```yaml
server:
  port: 8080
  host: 0.0.0.0

database:
  sqlite:
    path: ./data/mibee.db

prometheus:
  enabled: true
  metrics_path: /metrics
```

以 `MIBEE_` 为前缀的环境变量会覆盖配置项。

## 架构

```mermaid
flowchart TB
    subgraph BIN["mibee-steward，单二进制（CGO-free Go，内嵌 SvelteKit SPA）"]
        subgraph HTTP["Chi HTTP"]
            MW["JWT + TOTP 2FA · RBAC 能力 · 网络作用域 · CSRF · 限流"]
            API["/api/v1 handlers"]
        end
        subgraph SVC["服务层"]
            HB["心跳引擎<br/>（存活时间序列）"]
            NT["通知规则<br/>→ webhook / 邮件"]
            PT["拨测引擎<br/>（外网探测目标）"]
            CB["配置备份 sweep<br/>（SSH running-config）"]
        end
        subgraph V2["扫描器 v2，插件管线"]
            PR["探测源"] --> CL["分类器<br/>（YAML 指纹）"]
            CL --> HD["处理器<br/>（级联采集）"]
            HD --> PS["持久化"]
        end
        CD["变更检测<br/>+ SSE watch"]
        DB[("SQLite（WAL）<br/>sqlc 生成层")]
        SPA["内嵌 SPA"]
        MW --> API
        API --> HB & NT & PT & CB
        API --> V2 & CD
        SVC & V2 & CD --> DB
        SPA --- MW
    end
    AG["mibee-agent<br/>（远程局域网）"] -->|"上报 + 命令轮询"| MW
    PROM["Prometheus · Grafana · Alertmanager"] <-.->|"/metrics · /sd"| MW
```

```text
├── cmd/server/           # 中心入口（+ reset-admin-password 子命令）
├── cmd/agent/            # 远程局域网的分布式发现采集器
├── internal/
│   ├── api/              # Chi HTTP：handlers、middleware、routes
│   ├── authz/            # 网络作用域授权（scopeql + scoperesolver）
│   ├── changedetect/     # change_log + 进程内 Watcher（SSE）
│   ├── config/           # koanf 配置加载
│   ├── db/               # sqlc 生成的数据层（源自 db/schema.sql）
│   ├── domain/           # DTO 与共享类型
│   ├── metrics/          # Prometheus 收集器
│   └── service/          # 业务逻辑：scannerv2 引擎、心跳、探测、
│                          #   通知、配置备份等
├── web/                  # SvelteKit 5 SPA（go:embed 内嵌）
└── deploy/               # systemd、nginx、Docker、OpenWrt、Prometheus 告警
```

## 测试

```bash
# 运行所有测试
go test ./...

# 运行集成测试
make test
```

## 安全须知

- 切勿编辑 `internal/db/*.go` 文件，它们由 sqlc 生成
- 使用 `.env` 文件存放密钥，切勿提交
- SQLite 启用 WAL 模式以提升性能
- 所有功能测试必须在测试服务器上进行

## 贡献

1. Fork 本仓库
2. 创建功能分支
3. 进行修改
4. 为新功能添加测试
5. 运行 `make test` 确保一切正常
6. 提交 Pull Request

## 许可证

MiBee Steward 采用 [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0) 授权，另提供[商业许可](LICENSE-COMMERCIAL.md)，适用于闭源衍生或不想开源修改的 SaaS 场景。指纹语料库（`configs/fingerprints/`）采用 [CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授权。详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。

## 支持

如需支持，请在 GitHub 仓库中提交 issue，或联系开发团队。
