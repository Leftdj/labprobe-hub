# LabProbe 变更记录

## 0.14.3

本次为**基线归位**版本：仓库源码此前落后于线上镜像一个架构代际（仓库仍是
Router Core 之前的 0.10.13，线上已运行 Router Core v1 的 0.14.2），导致从仓库
构建的镜像无法启动。已按线上镜像的实际构建历史重建基线，使"仓库 → 镜像 → 运行"
重新成为同一条链路。

- **基线同步**：以线上镜像 `v0.14.2` 的 `/app` 源码替换仓库旧基线，补齐仓库
  从未收录的 `router_core/`（19 个模块）、`assistant/`（10 个模块）、
  `child_guard_service.py` / `official_child_guard.py` / `child_guard_schedule.py`、
  `rdpi_signature_service.py`、`router_capabilities.py`、`multi_router_gateway.py`、
  `speedtest_service.py`、`usage_aggregate.py`、`tcp_session_service.py`、
  `portmap_firewall.py`、`stun_port_config_patch.py`、`shinya_compat.py`、
  `http_response_compression.py`、`ipv6_neighbor_archive_patch.py`、
  `tools/repair_device_history.py`、`scripts/docker_preflight.py`。
  缺 `router_core` 时容器启动即 `ModuleNotFoundError`，儿童上网与 RDPI 图标匹配
  也会一并失效。
- **Dockerfile 改为整体复制**：`COPY *.py`、`COPY router|router_core|assistant`，
  不再使用手写文件允许清单。历史故障正是清单漏掉 `child_guard_service.py`，
  镜像带着缺陷出厂且构建仍显示成功。
- **构建期自检**：`scripts/docker_preflight.py` 解析 `hub_entry.py` 与 `hub.py`
  的真实 import，缺模块直接让构建失败。
- **CI 同步**：编译步骤改为 `compileall`，版本断言更新至 0.14.3，新增 preflight。

## 0.10.13

- 新增 `router_native_realtime.py`：Hub 按路由器自身节奏（500ms）直采官方 RPC，
  覆盖 `/api/router/realtime`、`/api/devices/realtime`、`/api/router/port-flow`、
  `/api/router/dashboard`，并经既有 WSS 发布器推送。
  - 数据源为 `devSta.get -m overview`（总速率/连接数/CPU/温度）、
    `devSta.get -m flow {"func":"interface_info"}`（WAN/WAN1 物理计数器）、
    `devSta.get -m user_list {"dataType":"timely"}`（终端累计字节差值）。
  - 帧内 `uploadBps/downloadBps` 统一为 **bit/s**；dashboard 的
    `telemetry.wan.uploadBps/downloadBps` 保持 **bytes/s**，与 APP 的显示口径一致。
  - 终端计数器不推进时**不估算、不清零**，沿用既有通道实测值并标记 `rateSource`。
  - 必须在 `install_router_lite_realtime_patch` 与 `install_hub_realtime_ws` 之后安装。
- 新增 `router_agent_selfheal.py`：路由器采集 Agent（labrelay）丢失后的自愈守护。
  - **默认关闭**，需显式设置 `ROUTER_AGENT_SELFHEAL=on`；自动 SSH 登录路由器属于
    敏感操作，不应对所有部署默认启用。
  - 凭据（`ROUTER_SSH_HOST` / `ROUTER_SSH_PASSWORD` / `ROUTER_AGENT_HUB_URL`）
    只能由部署方提供，本模块不含任何默认凭据；缺失时降级为只记录日志，不执行修复。
  - 心跳缺失但文件仍在 → 重启服务；文件缺失 → 用官方 `install.sh` 重装（带 1 小时冷却）。
  - 无法确定路由器名时拒绝重装（避免 Agent 以错误名字注册、APP 按名取指令仍匹配不上）。
  - 新增只读接口 `GET /api/router/agent/selfheal/status`，返回是否启用、缺失原因、
    心跳年龄与最近一次修复结果。

## 0.10.12 / LabRelay 0.2.28

- WireGuard 服务端支持 `POST` 别名方法与 `enabled: false/true` 开关控制；
- 下发服务端停用命令时自动将 `labwg0` 接口置为 down 并释放相关防火墙规则，避免与官方固件或第三方服务端冲突；
- LabRelay 升级至 0.2.28，配套 APP v0.10.52 build 207。

## 0.9.19 / LabRelay 0.2.11

- APP v0.10.15 build152 使用轻量路由接口成功响应作为 5 秒实时连接租约；APP 与 Hub 失联后停止终端实时请求、200ms 平滑渲染和缓存计算。
- 断线期间 APP 只保留一个路由恢复探测，并按 3 / 5 / 10 / 15 秒逐级退避；连接恢复后自动恢复每秒采样和短时平滑显示。
- Hub 的实时样本写入同样受 APP 租约约束：租约过期后，Relay 的尾部推送只用于返回“停止采样”状态，不再覆盖或追加路由与终端缓存。
- Hub 继续保留最后一帧有效内存样本用于页面连续性，但不写 SQLite、revision 或历史曲线，也不会由 Relay 推送续租。
- APP 退到后台、被关闭、网络中断或认证失败时，5 秒租约自然到期；LabRelay 随后退出每秒 `dev_sta` 采集并恢复 55 秒长轮询。
- 配套版本：APP v0.10.15 build152、Hub 0.9.19、LabRelay 0.2.11。

## 0.9.18 / LabRelay 0.2.11

- 实时数据源改为路由器本地 LabRelay，不再由 Hub 高频调用 eWeb/CMD，也不依赖路由器 WSS 的实际推送周期。
- APP 首次请求 `/api/router/realtime` 或 `/api/devices/realtime` 时，Hub 通过 55 秒长轮询立即唤醒 Relay；APP 持续前台请求时维持 5 秒需求租约。
- Relay 在本机并行执行 `dev_sta get -m ws_sysinfo '{"get":"fast"}'` 与 `dev_sta get -m user_list '{"devType":"all","dataType":"timely"}'`，沿用此前 SSH 快速读取的本地执行路径。
- Relay 只上传网速、连接数、CPU、内存、温度、运行时间及终端 MAC/实时上下行/连接数等小字段，不上传完整 Dashboard 或完整终端资料。
- Hub 的 APP 接口只读取内存样本，正常请求不等待路由器；完整设备、配置、DDNS、NAT 等仍走原有低频 eWeb 同步，互不阻塞。
- APP 退出前台且 5 秒需求租约到期后，Relay 停止高频本地采集和推送，恢复长轮询，避免全天产生无效流量。
- 路由与终端命令并行执行，单次本地命令限制约 1.4 秒；一个命令失败或超时不会阻塞另一个样本。
- 配套 APP 使用 v0.10.15 build151；Hub 升级到 0.9.18，路由器 LabRelay 必须升级到 0.2.11。

## 0.9.15 / LabRelay 0.2.10

- 路由器实时仪表盘与终端列表拆成独立线程，慢速终端 RPC 不再阻塞 WSS 快数据刷新。
- WSS 快照默认每 1 秒归一化并写入 Hub 内存，APP 可连续读取最新速率、连接数、CPU、内存和温度。
- 瞬时空响应不再清空已有仪表盘，Hub 会深度合并新快照并保留上一份完整配置，避免刷新时页面变白。
- 手动刷新立即返回并在后台更新终端和配置，不再长时间占用 APP 刷新按钮。
- 路由器状态接口统一返回中文，并区分“已连接且数据正常”“已连接正在同步”“连接恢复中”。
- Hub 直接复用现有 eWeb 会话读取完整 PPPoE 账号密码；固件仅返回部分字段时，由轻量 Agent 指令长轮询触发路由器本地 `dev_config network` 兜底，凭证只保存在 Hub 内存。
- LabRelay 默认启用 Hub 直连模式，不再上传完整仪表盘、终端列表和设备事件；仅保留 IPv6 邻居、6to6、端口映射及按需凭证兜底。
- Relay 使用 55 秒长轮询维持约 1 分钟的 IPv6 检查节拍；账号密码刷新会立即唤醒，不需要等待下一轮。状态心跳和端口映射状态降为 5 分钟。
- IPv6 快照仅在地址或邻居内容变化、或 15 分钟心跳时发送；忽略 REACHABLE/STALE 状态抖动，避免每天产生数 MB 无效流量。
- Hub 与 Relay 均拒绝空账号、空密码或掩码密码；无效结果不会覆盖上一份有效内存缓存，也不会确认刷新序号，后续会自动重试。
- 路由 NAT 结果继续携带请求上下文用于诊断；APP 的最近检测按 RFC3489/RFC5780 协议分组，STUN 端口不参与历史分组。
- Hub 版本保持 0.9.15；LabRelay 提升至 0.2.10，需要同步更新路由器端 Agent。

## 0.9.14 / LabRelay 0.2.9

- 新增路由器原生 NAT 诊断接口，支持 RFC 3489、RFC 5780、WAN/WAN1、可选 STUN 服务器与检测结果轮询。
- 新增 ReyeeOS Beta 在线版本检查接口，读取当前版本和可用固件列表；在实际安装负载确认前不执行升级。
- NAT 诊断与 Beta 检查复用现有 eWeb SID、Cookie 和 CMD 签名链路，不创建第二套登录会话。
- APP 路由器状态页可每约 2 秒读取 Hub 内存中的最新 WebSocket 快照；配置类 CMD 仍保持低频校准。
- Hub 版本提升至 0.9.14；LabRelay 继续使用 0.2.9，无需更新。

## 0.9.13 / LabRelay 0.2.9

- 新增锐捷 eWeb 原生 `/ws` WebSocket 长连接，直接接收 `static`、`slow`、`fast`、`recent_wan` 与 `daily_wan` 数据。
- 路由器实时 CPU、内存、温度、运行时间、WAN 速率、连接数、端口和无线电状态改由 WebSocket 主动推送，减少高频 CMD 轮询。
- WebSocket 连接后自动发送 `get_recent_wan`、`get_daily_wan`、`ping`，并每 10 秒发送 `keepalive`；断线后指数退避自动重连。
- CMD 继续负责终端列表、无线配置、DDNS、防火墙、端口映射等查询和控制；仪表盘配置默认每 30 秒校准一次。
- 合并 `acConfig.get / wireless` 与 WebSocket 无线实时状态，避免 WebSocket 空 `ssidList` 覆盖真实 Wi-Fi 名称。
- 兼容 WebSocket `port_status.List`、2.4G/5G 实时信道与利用率，并继续保留 HTTP/CMD 作为断线兜底。
- Hub 版本提升至 0.9.13；镜像继续保持轻量 AMD64/ARM64 双架构，不引入浏览器内核。

## 0.9.12 / LabRelay 0.2.9

- 路由器 eWeb 登录改为直接 HTTP 会话：先读取 `/cgi-bin/luci/` 中的动态 GibberishAES 密钥，再加密管理密码并调用 `/cgi-bin/luci/api/auth`。
- 登录成功后在 Hub 内存中缓存 `sid`、Cookie、token、sn 与登录时间；后续业务接口统一使用 `?auth=<sid>` 并复用同一个 `requests.Session`。
- 同时兼容 `password/limit/setInit` 与 `username/pwd/isCheckReadAgreement` 两种登录参数格式，适配不同 ReyeeOS/eWeb 固件。
- 只有收到 401/403、登录页重定向或本地会话到期时才串行重新登录一次，避免高频轮询导致重复登录和持续 403。
- 删除 Playwright、Chromium、Firefox、Selenium 与独立 `router-browser` 容器，Hub 恢复轻量 AMD64/ARM64 镜像。
- Hub 版本保持 0.9.12；APP 与 LabRelay 版本不变。

## 0.9.7 / LabRelay 0.2.8

- LabRelay 每小时执行一次 `df -h /overlay`，优先上报可写 Overlay 分区的真实磁盘利用率。
- 磁盘采集失败时保留上一次有效值，并按小时重试，避免高频执行 SSH/系统命令。
- 配合 APP v0.10.10 build140 增加 SSH 执行记录三级页面及可选命令文本复制。

## 0.9.6 / LabRelay 0.2.7

- LabRelay 从 `ws_sysinfo fast` 归一化磁盘/存储利用率并随路由器实时状态上报。
- 配合 APP v0.10.9 build139 发布，统一提升 Hub 与 LabRelay 版本号。
- 本次 Hub 与 LabRelay 不改变采集、存储、清理、更新或推送逻辑。

## 0.9.5 / LabRelay 0.2.6

- 新增 Agent 一键清理指令链路：APP 经 Hub 下发，LabRelay 清理 `/etc/labprobe/backups`、非必要 `/tmp` 日志和失效安装临时文件。
- 清理结果回传已删除分类、项目数量、异常项和回收空间；配置、当前程序和状态数据不会删除。
- 修复 Agent 状态上报可能误将清理任务按更新任务提前完成的问题。
- 路由器状态页 WAN、网络配置和 AP 信息改为固定四卡片布局，并修复背景图层与网口视觉。
- WAN 运营商由 LabRelay/Hub 识别；新增 WAN/WAN1 接口显示、LAN MAC 与按需读取的宽带账号密码。
- LabRelay 日志仅写 `/tmp`，单文件 256 KB、只保留一份轮换；取消周期性成功日志并加入同类错误 5 分钟限频。
- Hub 抑制 fast telemetry、raw/debug 大字段和无意义 revision，缩短 revision 保留并定期截断 WAL。
- Hub 版本提升至 0.9.5，LabRelay 版本提升至 0.2.6。

## 0.9.3 / LabRelay 0.2.4

- 修复 SQLite `revisions` 无界增长：高频缓存文档不再复制整份 JSON 到增量历史。
- 设备 RSSI、流量、在线时长等采样字段不再触发永久 revision；IP、在线状态、名称等有效变化仍会同步。
- `state.json` 忽略时间戳和内嵌设备采样，仅在真实状态变化时产生 revision。
- revision 默认最多保留 5000 条且不超过 7 天，旧客户端自动回退完整同步。
- 保留端口映射历史和路由器仪表盘功能，但高频数据只保存最新状态，不再造成数据库爆炸。

## 0.9.2 / LabRelay 0.2.3

- 新增路由器状态仪表盘数据链路：实时 CPU、内存、温度、WAN 速率与在线设备数。
- LabRelay 分频采集 `ws_sysinfo fast/slow`、`dev_config network`，网络配置按敏感字段白名单脱敏。
- Hub 增加路由器仪表盘内存缓存、HTTP 接口和 MQTT retained 主题，避免高频写入 SQLite。
- 支持 APP 手动刷新请求，由 Relay 在下一次实时上报中领取并完成完整采集。

## 0.9.x（当前开发分支）

- Hub 改为通用 Linux AMD64/ARM64 部署，并统一相对数据目录。
- 数据存储迁移到 SQLite，加入版本迁移、备份和校验机制。
- APP 同步改为首次全量、后续增量和定期校准。
- 取消配对码和 Client Token，恢复 APP_TOKEN 与 HOOK_TOKEN 鉴权。
- 锐捷侧业务采集、推送、重试和诊断统一由 Rust Agent 接管。
- 安装、升级、修复、重新配置和卸载统一使用 `scripts/labprobe-install.sh`。
- APP 与 Rust 更新清单由 `scripts/build_update_bundle.py` 统一生成。

## 0.7.x–0.8.x（历史版本）

早期 DSM/NAS 专用部署说明、逐版本发布记录和 Shell 采集方案已合并归档。为避免继续误用旧入口，仓库不再保留这些分散文件；完整历史仍可从 Git 提交记录查看。
