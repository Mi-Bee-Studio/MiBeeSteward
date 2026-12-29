# 单机部署

本指南涵盖 MiBee Steward 的单机生产环境部署方法，包括二进制、Docker、Nginx 反向代理、备份策略和安全加固。

## 部署形态选择

MiBee Steward 提供多种部署形态，请根据场景选择：

| 部署形态 | 适用场景 | 说明 |
|---|---|---|
| **单机二进制** | Linux 服务器、虚拟机 | 直接运行，systemd 管理，最简部署 |
| **Docker** | 容器化环境、需要快速部署 | GHCR 预构建镜像或本地构建，多架构支持 |
| **OpenWrt 路由器** | 路由器上直接运行 | 解锁 Tier-1 路由器专属发现信号（DHCP/conntrack/hostapd/dns_log），详见 [OpenWrt 部署](openwrt.md) |
| **fnOS（飞牛）NAS** | 飞牛 NAS 上原生安装，无需 Docker | Release 页下载 `.fpk`：单静态二进制 + 内嵌 SPA，由飞牛应用中心托管生命周期；详见 [deploy/fnos/README.md](../../deploy/fnos/README.md) |
| **分布式** | 多局域网/多站点 | 一个中心 + 多个采集器，跨网段统一管理，详见 [分布式部署](distributed.md) |

如果只有一个局域网且设备数量可控，单机部署即可满足需求。

```mermaid
flowchart TD
    A["开始：设备分布在哪些网络？"] --> B{"多个局域网 / 站点？"}
    B -->|"是"| D["分布式部署：中心 + 采集器"]
    B -->|"否，单一网络"| C{"需要路由器专属发现源？"}
    C -->|"是"| E["OpenWrt 路由器部署"]
    C -->|"否"| F{"已有容器化环境？"}
    F -->|"是"| G["Docker 部署：host 网络模式"]
    F -->|"否"| H["单机二进制部署：systemd 管理"]
```


### 打包路线与非目标（决策记录，2026-10-24）

已交付：nfpm 产线的 **deb/rpm**（amd64/arm64/armhf，#620）与 OpenWrt ipk/apk/tar.gz 家族；apt/yum **软件仓库**在 deb/rpm 收到真实用户反馈前排期（#621），Home Assistant add-on 与 Helm chart 同样等待需求信号（#622、#623）。

按需备选池（nfpm 同一路径，信号出现时产出成本低）：**pacman**（Arch/Manjaro；只出产物不进 AUR 维护）、**Alpine apk**（与 OpenWrt 24.10+ 包同属 apk-tools 家族但仓库/ABI 策略各自独立；静态二进制使产物近乎零成本）、**nix flake**（独立路径非 nfpm；群体小众）。

明确不做：**snap**（扫描器需要 raw socket 做 ICMP/ARP，沙箱与产品天性相克）、**flatpak / AppImage**（面向 GUI 应用的格式；本产品是无头服务）、**Homebrew**（macOS 非目标平台）、**群晖 SPK / 威联通 QPKG**（每厂商 SDK 锁定与签名负担，而 NAS 上的 Docker 已服务该场景）。

## 二进制部署


### 下载

从 [v0.11.0 Release](https://github.com/Mi-Bee-Studio/MiBeeSteward/releases/tag/v0.11.0) 下载对应平台的预编译 binary（amd64/arm64），或从源码构建。单机部署使用**中心**二进制（源码入口 `cmd/server`，约 24MB，内嵌 SvelteKit Web 界面）；纯采集器（Rust `agent-rs/` workspace，约 4.8MB，无内嵌界面）用于 [OpenWrt](openwrt.md) 与 [分布式](distributed.md) 场景。每个版本另附每架构一个 **`-full` 变体**，编入可选的 LLDP/CDP 监听与 ARP 扫描（需 `CAP_NET_RAW`；见[构建变体矩阵](build-variants.md)）；全部 center 二进制的校验和在 `SHA256SUMS.center`：

```bash
git clone https://github.com/Mi-Bee-Studio/MiBeeSteward.git
cd mibee-steward
make build
# 或交叉编译
make build-linux-amd64
```


### 软件包安装（deb / rpm）

Debian / RHEL 系主机可以跳过下面的手工步骤：每个版本附带原生软件包——`mibee-steward`（center）与 `mibee-agent`（agent），各有 `.deb` / `.rpm` 双格式、amd64 / arm64 / armhf（rpm 侧为 armv7hl）三架构（校验和 `SHA256SUMS.deb-rpm`）：

```bash
# Debian / Ubuntu / Armbian（apt 可直接装本地文件；arm64 / armhf 同理）
sudo apt install ./mibee-steward_0.11.0_amd64.deb
# Fedora / RHEL / openSUSE
sudo dnf install ./mibee-steward-0.11.0-1.x86_64.rpm
```

首次安装会自动完成下面二进制部署的全部手工步骤：铺出完全相同的目录布局（`/opt/mibee-steward` 下的二进制 + configs、`/usr/lib/systemd/system/` 下的 systemd unit、logrotate、`backup.sh`），**生成 `/opt/mibee-steward/configs/config.yaml`**（随机 `jwt_secret`；admin 密码留空——Web 界面首启时在浏览器里创建；`cookie_secure: false` 局域网明文 HTTP 默认——上 nginx+TLS 后改回 `true`），打开并持久化 `net.ipv4.ping_group_range`（非特权 ICMP），随后启用并启动服务。Web 界面在 `http://<host>:8080`。

注意：

- 服务以**数字 uid/gid 1000** 运行（unit 刻意如此，见其注释）；postinst 会把 `/opt/mibee-steward` 整体 chown 到 1000:1000。若本机 1000 不是预期账号，用 unit drop-in 覆盖。
- 升级 = 安装新包：包脚本不主动改写配置与数据（配置只在首次安装生成）。`apt purge` / `dnf remove` 删除生成配置，但刻意保留 `data/`。**跨 schema 边界仍必须按下文重建数据库，不能把“安装新包”当作数据迁移。**
- 从手工二进制安装迁移到包安装可直接进行（存量配置保留），但先移除手工拷贝的 `/etc/systemd/system/mibee-steward.service`——`/etc` 下的 unit 会永久遮蔽包内 unit（postinst 也会提示这一点）。
- agent 包 `mibee-agent` 生命周期相同：`/etc/mibee/agent.yaml` + 专用 `mibee-agent` 系统用户；`network.name`/`cidr` 从默认路由推导，`center.url` / `center.auth_token` 未填时服务保持停止（[distributed.md](distributed.md)）。
- 包只带默认构建；`-full` 能力变体仍是手工构建（[构建变体](build-variants.md)）。


### 最小配置

```bash
# 创建用户和目录
sudo useradd -r -s /usr/sbin/nologin -d /opt/mibee-steward mibee
sudo mkdir -p /opt/mibee-steward/{data,data/uploads,data/backups,configs}

# 复制文件
sudo cp mibee-steward /opt/mibee-steward/
sudo cp -r configs/* /opt/mibee-steward/configs/
sudo chown -R mibee:mibee /opt/mibee-steward
sudo chmod +x /opt/mibee-steward/mibee-steward
```


### 配置生产环境

```bash
sudo cp /opt/mibee-steward/configs/config.production.yaml /opt/mibee-steward/configs/config.yaml
sudo nano /opt/mibee-steward/configs/config.yaml
```

关键配置项：

```yaml
auth:
  jwt_secret: "<32位随机字符>"  # openssl rand -base64 32
  initial_admin_password: "<强密码>"
  cookie_secure: true
  cookie_same_site: "strict"
```


### Systemd 服务

```bash
sudo cp deploy/mibee-steward.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable mibee-steward
sudo systemctl start mibee-steward
```

服务内置安全加固：`NoNewPrivileges=true`、`ProtectSystem=strict`、`ReadWritePaths=/opt/mibee-steward/data`。

## Docker 部署


### 使用预构建镜像（GHCR / Docker Hub）

从 v0.4.0 起，每个 release 自动发布多架构容器镜像（amd64 / arm64）到 GitHub Container Registry，并同步镜像到 Docker Hub（`mibeestudio/mibee-steward` 与 `mibeestudio/mibeesteward` 两个仓库）。镜像标签支持 `latest`、`:版本号`（如 `0.4.0`）、`:主.次版本`（如 `0.4`）与 `:commit-sha`；稳定别名（`latest` / `主.次版本`）始终指向最新的稳定版，不会指向预发布版：

```bash
# 拉取最新版 — GHCR
docker pull ghcr.io/mi-bee-studio/mibeesteward:latest

# 拉取最新版 — Docker Hub（同一镜像，匿名拉取；两个仓库都可用）
docker pull mibeestudio/mibee-steward:latest
docker pull mibeestudio/mibeesteward:latest

# 或锁定具体版本（任一仓库源）
docker pull ghcr.io/mi-bee-studio/mibeesteward:0.11.0
docker pull mibeestudio/mibee-steward:0.11.0
```

预构建镜像是**非特权变体**（LLDP/eBPF 编译为 stub）。如需被动探测能力，用源码 + `make docker-build-priv` 自行构建。


### docker-compose

以下为**简化示例**（单服务 + host 网络的等价写法）。仓库自带的 `docker-compose.yml` 实际提供 `bridge` / `host` / `macvlan` 三个 profile 与共享构建锚点，建议直接使用：

```yaml
services:
  mibee-steward:
    build: .
    network_mode: host          # 生产用 host 模式（见下节）
    volumes:
      - mibee-data:/data
      - ./configs/config.yaml:/app/configs/config.yaml:ro
    restart: unless-stopped

volumes:
  mibee-data:
```


### 网络模式选型（重要）

MiBee Steward 的扫描器在网络命名空间层面工作，**容器的网络模式直接决定探测效果**。`docker-compose.yml` 提供三个 profile：

| Profile | 启动命令 | 探测效果 | 适用场景 | 限制 |
|---|---|---|---|---|
| `bridge`（默认） | `docker compose --profile bridge up` | 仅 TCP/SNMP/HTTP/TLS/RTSP/ONVIF 可靠；**ICMP、ARP/MAC 发现严重缺失** | UI 演示、开发 | 看不到真实 LAN，设备 MAC 基本拿不到 |
| `host`（**推荐**） | `docker compose --profile host up` | ≈ 裸机部署，探测完整（ICMP、`/proc/net/arp`、多播） | **生产环境** | 占用宿主机 8080 端口；需 `cap_add: NET_RAW,NET_ADMIN` |
| `macvlan` | `docker compose --profile macvlan up` | 容器独占一个 LAN IP，ARP/MAC 可用 | 需要容器以独立设备身份出现在 LAN | 宿主机↔容器默认不可达（需手动加 macvlan shim 接口） |

```mermaid
flowchart LR
    A["容器"] -->|"bridge：NAT 隔离"| B["只能看到 bridge 网关，ARP 表基本为空"]
    A -->|"host：共享宿主机网络栈"| C["可见完整 LAN，探测效果 ≈ 裸机"]
    A -->|"macvlan：独占 LAN IP"| D["以独立设备身份接入 LAN"]
```

实测经验进一步印证：bridge 模式下基本拿不到设备 MAC，host 网络模式下接近全量，生产扫描务必使用 host 网络模式。

> ⚠️ **为什么 bridge 模式不能用于真实盘点**
> Docker 默认 bridge 把容器放在 NAT 后面。后果：
> 1. **ARP/MAC 失效**：容器读 `/proc/net/arp` 只能看到 bridge 网关一条记录，LAN 设备的 MAC 几乎全拿不到（`ARPProbe`、`ARPCacheSource`、`LookupMACPostScan` 都依赖此文件）。
> 2. **ICMP 失效**：跨 NAT 的 ping 回包常被丢弃，心跳的 30s 主动探测会把 LAN 设备误判为离线。
> 3. **被动多播失效**：bridge 不转发 224/239 多播，mDNS/SSDP 监听源会自禁用。
>
> 补救：bridge 模式下在 `scanner.router_arp.routers` 里列出网关路由器 IP，让扫描器通过 SNMP walk 路由器的 ARP 表补 MAC；但这只能补 MAC，救不了 ICMP/多播。


### host 模式完整示例

```bash
# 1. 准备配置
cp configs/config.docker.yaml configs/config.yaml
#    编辑 jwt_secret / initial_admin_password / network.cidr

# 2. 构建并启动（host profile）
docker compose --profile host up -d --build

# 3. 验证
curl -s http://localhost:8080/api/v1/health
```

如需 LLDP 原始帧监听或 eBPF 被动观察者（默认镜像是 no-op stub），构建时加 build tag：

```bash
BUILD_TAGS=WITH_LLDP,WITH_EBPF docker compose --profile host build
# 运行时 eBPF 额外需要 cap_add: BPF + NET_ADMIN，内核 ≥6.6（BTF 可选）；
# systemd 部署改用 deploy/mibee-steward-ebpf-dropin.example.conf
```

**国内网络构建加速**：

```bash
NPM_REGISTRY=https://registry.npmmirror.com \
GOPROXY=https://goproxy.cn,direct \
docker compose --profile host build
```

Makefile 封装了常用流程：`make docker-up`（host profile，推荐）、`make docker-up-bridge`（演示）、`make docker-up-macvlan`、`make docker-build-priv`（特权变体）。


### 直接运行预构建镜像

```bash
docker run -d --name mibee \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v mibee-data:/data \
  -v "$PWD/configs/config.yaml:/app/configs/config.yaml:ro" \
  ghcr.io/mi-bee-studio/mibeesteward:latest
```

## Nginx 反向代理 + TLS

将 MiBee Steward 放在 Nginx 反向代理后面，配置 TLS 加密和安全头：

```nginx
server {
    listen 80;
    server_name your-domain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name your-domain.com;

    ssl_certificate /etc/nginx/ssl/cert.pem;
    ssl_certificate_key /etc/nginx/ssl/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;

    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        client_max_body_size 100m;
    }

    location /metrics {
        proxy_pass http://127.0.0.1:8080;
        allow 127.0.0.1;
        deny all;
    }
}
```

启用并测试：

```bash
sudo ln -s /etc/nginx/sites-available/mibee-steward /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl restart nginx
```

**SSL 证书（Let's Encrypt）**：

```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d your-domain.com
# 自动续订：0 12 * * * /usr/bin/certbot renew --quiet
```

## 数据与备份


### 数据位置

权威数据默认位于 `./data/mibee.db`（二进制部署）或容器内 `/data/mibee.db`（Docker 部署）；同目录还包含 `heartbeat.db`、`probe_ext.db`、`uploads/`、托管指纹目录与 `instance-id`。备份命令会覆盖数据目录中的全部顶层 SQLite 文件和其余普通文件。


### 备份策略

推荐使用内置备份命令（不依赖宿主 `sqlite3`）：

```bash
# 默认写入 ./data/backups/mibee-<时间戳>/，保留 7 天
./mibee-steward backup -config configs/config.yaml

# 指定位置与保留期
./mibee-steward backup -config configs/config.yaml \
  -output /var/backups/mibee -retention-days 30

# 兼容旧 cron/脚本入口（内部调用同一个内置命令）
/opt/mibee-steward/scripts/backup.sh \
  /opt/mibee-steward/data/mibee.db /opt/mibee-steward/data/backups 30
```

每个备份包包含：

- `databases/*.db`：通过 SQLite `VACUUM INTO` 获取在线一致性快照；
- `uploads/`、`fingerprints/`、`instance-id` 等数据目录文件；
- `config.yaml`：恢复加密凭据所需的 master key/JWT 配置；
- `manifest.json`：文件大小、SHA-256、SQLite `user_version` 与完整性校验结果。

**备份包包含密钥，必须按敏感数据保护。** 备份目录权限为 `0700`，文件为 `0600`；异地备份应再加密。只有通过完整校验的备份包才会参与保留期清理。


### 自动养护

每轮保留清理（默认每 6 小时，`retention.sweep_interval_hours`）同时执行存储健康巡检：WAL 检查点并截断（`PRAGMA wal_checkpoint(TRUNCATE)`，将预写日志页折回主文件，`-wal` 归零）、刷新 SQLite 统计信息（`PRAGMA optimize`），并将磁盘体积与高容量表行数导出到 Prometheus：

| 指标 | 标签 | 含义 |
|---|---|---|
| `mibee_db_size_bytes` | `db`（main/heartbeat）、`kind`（db/wal） | 磁盘文件体积 |
| `mibee_db_table_rows` | `db`、`table` | 高容量表行数 |

这是容量规划的增长基线，也是自监控样例（见 `deploy/prometheus`）中库体积告警的数据源。

所有导出指标均有开箱即用的 Grafana 面板（`deploy/grafana/`），见[生态集成指南](integrations.md)。


### 容量规划（实测基线）

在 85 台设备的局域网、默认保留窗口（扫描结果 30 天、心跳结果 7 天、服务证据 14 天）下实测：

- 稳态：主库约 150 MB + 心跳库约 4 MB
- 增长主要由 `scan_results`（每任务 × 每 IP × 每轮扫描一行，/24 每 30 分钟一轮 ≈ 1.2 万行/天）与 `heartbeat_results`（每探测每 tick 一行，30 台 × 3 探测 × 2880 tick/天 ≈ 26 万行/天，7 天清理）主导
- 经验值：默认保留窗口下按**每台被扫描设备每月约 2 MB** 预算；之后关注 `mibee_db_size_bytes`，若偏离线性增长，用 `mibee_db_table_rows` 定位哪张表在累积（清理器卡死表现为单表单调增长）


### 验证与恢复

先验证备份包，再执行不写盘的恢复预演：

```bash
./mibee-steward verify-backup /path/to/mibee-YYYYMMDD_HHMMSS
./mibee-steward restore -dry-run \
  -data-dir ./data -config configs/config.yaml \
  /path/to/mibee-YYYYMMDD_HHMMSS
```

停服后恢复：

```bash
sudo systemctl stop mibee-steward
sudo ./mibee-steward restore -force \
  -data-dir /opt/mibee-steward/data \
  -config /opt/mibee-steward/configs/config.yaml \
  /path/to/mibee-YYYYMMDD_HHMMSS
sudo systemctl start mibee-steward
```

恢复会先校验全部文件，再在目标旁暂存完整副本，最后原子切换；旧数据保留为 `*.pre-restore-<时间戳>`。默认拒绝跨核心 schema 恢复，保持“备份 → 新库 → 重扫”的既定边界；只有明确的取证/兼容场景才使用 `-allow-schema-mismatch`。旧的单文件 `.db` 备份仍可手动恢复，但不包含旁库与文件。

## 升级

> **Schema v12（#788，不就地升级）**：可选 AI Copilot 新增仅计数的每日用量账本。从 schema v11 升级需备份 → 新库 → 重扫；Copilot 设置与用量计数不迁移。`copilot.enabled=false`（默认）时不会创建 AI 客户端、worker 或外网请求。

> **Schema v13（Identity v1，不就地升级）**：软合并/撤销历史、已批准 MAC 别名与中心侧 DHCP/ARP 观测需要全新数据库。先备份，再用新库启动并重扫；身份治理与观测历史不迁移。

> **v0.10.0 重要升级说明（schema v9 → v10 → v11，不就地升级）**：从 v0.9.x 或更早数据库升级时，先运行 `scripts/backup.sh` 备份，再删除旧数据库并从全新数据库启动，最后重新扫描回填。**拨测历史序列会清零，归档条目不会随重建保留**，会在设备离线周期中重新积累。v11 内部的小版本升级仍只需替换二进制。agent 建议同步升级到 **0.2.4**；旧 agent 仍可上报，但 HostNet 归因、SNTP 时钟偏移、UDP DNS 重传与链式压缩指针解析等新能力需要 0.2.4。

### v0.9.x → v0.10.0 跨界操作

1. **停服并备份**：运行 `scripts/backup.sh`，另存一份 `configs/config.yaml`。
2. **删除旧库**：删除 `data/mibee.db`（以及残留的 `-wal` / `-shm`）；不要把备份直接改名成新库。
3. **启动 v0.10.0**：使用现有配置创建 v11 全新数据库，随后执行扫描重新发现并回填设备。
4. **恢复质量矩阵**：二进制/systemd 与 Docker 升级若缺少 `probe.quality` 键，默认值现已改为开启；按“设置 → 探针”开关或 `doctor` 提示核对。OpenWrt 保配置升级由 `migrate-config.sh` 自动补齐默认块。
5. **验证**：确认设备台账、拨测页「出口与路径」、站点矩阵与网络中心有数据，再恢复告警规则。

### 二进制升级（同一 schema 内）

```bash
sudo systemctl stop mibee-steward
# 替换 binary（数据文件不受影响）
sudo cp mibee-steward /opt/mibee-steward/
sudo systemctl start mibee-steward
```


### 软件包升级（deb / rpm）

在旧包上直接安装新包即是全部升级动作：prerm 停服务 → postinst 重启，配置与数据保留。下方数据兼容性规则同样适用。


### Docker 升级

```bash
docker compose pull  # 拉取新镜像
docker compose up -d
```

数据兼容性：自 v0.7 起 schema 只在首次启动时全新创建，不做原地升级。记录为旧版本号的数据库会在启动时被拒绝并给出指引；**schema v9 → v10 的跨界数据库必须重建，schema v10 → v11 同样如此，不能仅替换二进制或安装新包**。schema 版本兼容时（v0.10.x → v0.11.0 同为 SchemaVersion 13），替换二进制或安装包即完成升级。ARMv7 设备无 release 预编译产物，需本地 `make build-linux-arm` 交叉编译。

> **跨 schema 8 → 9（资产档案库组合，#662–#669）**——新建库后有两点需要预期：
>
> 1. **档案学习窗从部署日重新起算**。周期模式豁免（`archive.smart.*`）从 `asset_archive_events` 学习，而这是张从零开始的新表——一台「每年十一月总会回来」的设备需要重新积累约两个月（一个学习周期）的出现点，智能豁免才会重新生效。已知回归规律的设备可以先用 `force_active` pin 立即保护。
> 2. 台账列（`lifecycle_state` / `owner` / `asset_no`）与标签指派只在新数据库中存在；若旧资产库把这些数据记在 `user_attributes` 或设备备注里，需要重新录入——旧库的 CSV 导出（设备页 → 导出）是现实的迁移来源。


### Home Assistant add-on（#622）

add-on 源包在 `deploy/homeassistant`（拷入独立 hassio-addons 仓库；镜像在 GHCR release 之上包一层 options→env 入口）。`host_network: true`——扫描器即其所在 LAN；状态落 `/data/steward` 升级保留；密钥为 add-on options 且空白即安全默认（空 master key 宁禁用 v3 凭据库不造弱钥；admin 密码永远走浏览器首启）。HA 盒上的 center 覆盖该盒桥接的 LAN——多网段站点仍需每段一个 agent 汇报至此。

### apt / yum 软件仓库（#621，需求信号前保持手动）

发布器已就绪但**手动触发**（workflow `apt-yum-repo`，workflow_dispatch）：以专用 GPG 密钥签名 release 的 deb/rpm 产物（secrets `GPG_PRIVATE_KEY` / `GPG_PASSPHRASE`——私钥绝不入库），reprepro 建 apt 池、createrepo_c + rpmsign 建 yum 树，把 `apt/`、`yum/` 与公钥 `KEY.gpg.asc` 发布到 `gh-pages` 分支。未配置 secrets 时带提示退出、什么都不发——未签名仓库比没有仓库更糟。

启用后安装即：

```bash
# Debian/Ubuntu
curl -fsSL https://mi-bee-studio.github.io/MiBeeSteward/KEY.gpg.asc | sudo tee /etc/apt/keyrings/mibee.asc
echo "deb [signed-by=/etc/apt/keyrings/mibee.asc] https://mi-bee-studio.github.io/MiBeeSteward/apt stable main" | sudo tee /etc/apt/sources.list.d/mibee.list
sudo apt update && sudo apt install mibee-steward

# Fedora/RHEL（rpm 产物带签名后）
sudo rpm --import https://mi-bee-studio.github.io/MiBeeSteward/KEY.gpg.asc
sudo dnf config-manager --add-repo https://mi-bee-studio.github.io/MiBeeSteward/yum
```


### Home Assistant add-on（#622）

add-on 源包在 `deploy/homeassistant`（拷入独立 hassio-addons 仓库；镜像在 GHCR release 之上包一层 options→env 入口）。`host_network: true`——扫描器即其所在 LAN；状态落 `/data/steward` 升级保留；密钥为 add-on options 且空白即安全默认（空 master key 宁禁用 v3 凭据库不造弱钥；admin 密码永远走浏览器首启）。HA 盒上的 center 覆盖该盒桥接的 LAN——多网段站点仍需每段一个 agent 汇报至此。


### Kubernetes / k3s（Helm，#623）

center 附带 Helm chart（`deploy/helm/mibee-steward`，CI lint 把关）。架构**单实例设计**：状态为 RWO PVC 上的 SQLite（WAL），`replicas: 1` 锁死、策略 Recreate——双写不是拓扑，更多 LAN 覆盖意味着更多 **agent** 而非更多 center 副本。pod 默认**不做** hostNetwork：预期形态是混合部署——center 在集群内、每目标 LAN 一个 agent 在集群外，指向 service/ingress URL。

密钥永不进 values：创建 Opaque secret（`MIBEE_AUTH_JWT_SECRET`、`MIBEE_SECURITY_MASTER_KEY`、`MIBEE_AUTH_INITIAL_ADMIN_PASSWORD`）并 `--set secrets.existingName=...`；评估安装可 `--set secrets.create=true`（随机 jwt、浏览器首启设密；master key 保持未设）。详见 `deploy/helm/mibee-steward/README.md`。

### 管理员密码重置

忘记 `admin` 密码时无需改库：

```bash
sudo /opt/mibee-steward/mibee-steward reset-admin-password -config /opt/mibee-steward/configs/config.yaml
# 交互输入新密码，或：-password '新密码' / 环境变量 MIBEE_RESET_PASSWORD
```

## 安全清单

- [ ] **非 root 运行**：创建专用用户（如 `mibee`），不以 root 身份运行服务
- [ ] **JWT 密钥**：使用 `openssl rand -base64 32` 生成强密钥，勿使用默认值
- [ ] **管理员密码**：设置强密码（12+ 字符），启用 `cookie_secure` 和 `cookie_same_site`
- [ ] **防火墙**：仅开放必要端口（80/443），内网扫描端口 8080 不对外暴露
- [ ] **反向代理 TLS**：生产环境必须通过 Nginx 等反向代理配置 HTTPS
- [ ] **Metrics 端点**：仅允许 localhost 访问 `/metrics`，勿对外暴露 Prometheus 指标
- [ ] **定期备份**：配置 cron 每日自动备份 SQLite 数据库
- [ ] **日志监控**：使用 `journalctl -u mibee-steward -f` 或 JSON 格式日志进行监控

## 健康检查与监控

```bash
# 服务健康状态
curl -s http://localhost:8080/api/v1/health
# 响应: {"status":"ok","db":"ok","version":"0.x.x"}

# Prometheus 指标（仅 localhost）
curl -s http://localhost:8080/metrics
```

关键指标：`mibee_devices_total`（设备总数）、`mibee_heartbeat_checks_total`（心跳检查总数）、`mibee_heartbeat_latency_seconds`（心跳延迟）。

仓库内置 Prometheus 告警规则（`deploy/prometheus/alert_rules.yml`，共 5 条）：

| 规则 | 触发条件 |
|---|---|
| `MiBeeStewardDown` | 实例不可达 |
| `HighErrorRate` | `mibee_api_requests_total` 计算 5xx 占比 >5%（5 分钟） |
| `HeartbeatFailures` | 心跳失败/超时占比 >30%（5 分钟，按 status 标签过滤） |
| `DatabaseLocked` | DB 锁引发的 5xx 持续突增 |
| `HighMemoryUsage` | 常驻内存 >500MB |

配套的 `deploy/prometheus/alertmanager.yml` 与抓取配置（含 `/sd` 服务发现）也在同目录。另可参考 `deploy/prometheus/` 接入指南。

嵌入式 SPA 提供实时设备状态仪表板、心跳监控图表和设备运行时间统计。
