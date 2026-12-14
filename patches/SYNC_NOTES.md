# patches/ 新增模块说明（网络详情 · Wi-Fi 设置 · Wi-Fi 体检）

这三个模块原先只存在于开发环境的 `/patches` 目录，仓库里没有，
因此从仓库构建出的镜像是**缺页**的：网络详情、Wi-Fi 设置、Wi-Fi 体检三块
在 App 里都拿不到数据（接口 404）。本次把线上运行的版本归档进仓库。

## 文件

| 文件 | 作用 | 主要接口 |
| --- | --- | --- |
| `router_network_details.py` | 网络详情只读聚合：WAN/LAN、连接数、固件 uptime、DNS、公网出口、SSH 直读 netifd | `GET /api/router/network/details` |
| `router_wifi_page.py` | Wi-Fi 设置页读写：SSID、密码、双频合一、MLO、频段开关、加密方式、访客 Wi-Fi、限速、二维码 | `GET/POST /api/router/wifi/*` |
| `router_wifi_insight.py` | Wi-Fi 体检：信道/干扰/速率建议，带缓存与手动刷新 | `GET /api/router/wifi/insight`、`POST /api/router/wifi/insight/refresh` |

三个模块都由 `apply_tunnel.py` 在容器启动时从 `/patches` 复制到 `/app`，
并在 `hub_entry.py` 里接线（幂等：已接线则跳过）。

## 依赖

同目录补丁：`system_tools_routes.py`、`router_uci_wireless.py`、
`router_be72_wireless.py`；镜像内模块：`router_native_realtime.py`。

`router_wifi_page.py` 写配置时会 `CONFIG_GATE.set()` 让 1s 实时轮询临时让路，
避免单线程配置通道被轮询挤超时。镜像里的 `router_native_realtime.py`
必须导出 `CONFIG_GATE`，否则让路自动降级为不生效（不会报错，但写配置期间
可能出现读超时）。

## 配置项

- `LABPROBE_BE72_ROUTER_MARKERS`：逗号分隔的主路由器名关键字。
  Wi-Fi 模块按主路由器名判定机型族（`be72` = acConfig 模型，其余 = devConfig）。
  若主路由器名里不含 `be72`，用这个变量补充，例如
  `LABPROBE_BE72_ROUTER_MARKERS=myrouter,study-room`。读取失败时会自动换另一族重试一次。

## 不需要的配置

三个模块不含任何硬编码的主机地址、账号或密码。路由器 SSH 直读走
`ROUTER_SSH_HOST` / `ROUTER_SSH_USER` / `ROUTER_SSH_PASSWORD`，
未配置时对应字段返回"该 Hub 未配置路由器 SSH"，不做估算。

## 同批同步的另外两处

- **根目录 `router_native_realtime.py` 升到线上版本**：采集节奏从 0.5s 调到
  1.0s（固件本身就是 1Hz 刷新，0.5s 有一半请求拿到同一帧，却把单线程配置通道
  挤到超时），新增 `CONFIG_GATE` 让 `router_wifi_page.py` 写配置时能让轮询让路，
  并补上只在官方 eWeb `/ws` 流里出现的 2.4G/5G 射频温度。
  同时修正一处既有缺陷：数据锁放行清单在 `hub.py` 里是 tuple，旧代码按 list
  判断后 `append`，导致 `/api/router/realtime` 等高频只读接口从未真正放行；
  现改为整体替换成新元组。
- **`apply_tunnel.py` 的数据锁放行补两项**：`/api/router/system`
  （`system_tools_routes.py`，重启/定时任务要等路由器）与
  `/api/router/wireless/uci`（`apply.py`，uci 无线读写要落盘+回读）。
