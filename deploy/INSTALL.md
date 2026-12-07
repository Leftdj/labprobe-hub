# LabProbe Hub 0.14.3 部署说明

面向：**路由器型号相同、自己有一台能跑 Docker 的机器**的使用者。
不需要联网构建，导入镜像即可运行。

## 0. 前置条件

- Docker 与 Docker Compose v2（`docker compose version` 能输出版本号）。
- 一台 24 小时开机的机器（NAS / 小主机 / 迷你 PC），x86_64 架构。
- 与镜像来源一致的路由器型号；Router Core v1 走锐捷官方 JSON-RPC，
  型号不一致时部分接口会返回 `router_unavailable`，属预期行为。
- 手机与这台机器在同一局域网，或该机器有公网/隧道地址。

## 1. 导入镜像

```bash
docker load -i labprobe-hub-0.14.3-image.tar.gz
docker images | grep labprobe-hub     # 应看到 labprobe-hub 0.14.3
```

## 2. 准备目录与配置

把 `compose.yaml` 与 `.env.example` 放到同一目录（例如 `/opt/labprobe-hub`）：

```bash
mkdir -p /opt/labprobe-hub/{data,config,backups,logs,update-repository}
cd /opt/labprobe-hub
cp compose.yaml .
cp .env.example .env
```

编辑 `.env`，**六项必填**：

| 变量 | 说明 |
| --- | --- |
| `HUB_ADVERTISE_URL` | App 里填的 Hub 地址，如 `http://192.168.1.100:58443` |
| `HUB_HOST_IPV4` | 这台机器的局域网 IPv4 |
| `APP_TOKEN` | App 与 Hub 的共享令牌，自行生成随机串 |
| `HOOK_TOKEN` | 路由器回调令牌，与 APP_TOKEN 不同 |
| `ROUTER_EWEB_URL` | 路由器管理地址，如 `http://192.168.1.1` |
| `ROUTER_EWEB_PASSWORD` | 路由器管理密码 |

生成令牌可用：`head -c 32 /dev/urandom | base64`

## 3. 启动

```bash
docker compose up -d
docker compose ps          # STATUS 应为 Up (healthy)
curl -s http://127.0.0.1:58443/health | head -c 200
```

`/health` 返回 `"ok": true` 即成功。首次启动约 20–40 秒。

## 4. App 侧

1. App 设置里填 Hub 地址（与 `HUB_ADVERTISE_URL` 完全一致，注意 `http`/`https`）与 `APP_TOKEN`。
2. 在 App 里登录一次路由器（地址 + 密码），Hub 会把凭据加密保存在 `./data`。
3. 实时页的数据源标识应为 `router_rpc_500ms`，即 Hub 按路由器自身 500ms 节奏直采。

## 5. 常见问题

- **容器反复重启**：`docker compose logs --tail 60`。多为 `.env` 必填项为空。
- **接口返回 `router_unavailable`**：`ROUTER_EWEB_URL` 或密码未填 / 填错；或路由器型号不匹配。
- **儿童上网无法下发**：需要路由器侧的采集 Agent（labrelay）在线。
  App 的「路由器 Agent 在线」为 true 才可下发；Agent 丢失可用自愈功能恢复（见下）。
- **日志被 `native realtime rpc ... failed` 刷屏**：每类告警 60 秒最多一条，
  出现即为路由器不可达，先解决连通性。

## 6. 可选：Agent 自愈

默认关闭。开启后 Hub 会在 Agent 心跳超过 10 分钟且文件缺失时，
用官方 `install.sh` 通过 SSH 重装 Agent（1 小时冷却）。

```ini
ROUTER_AGENT_SELFHEAL=on
ROUTER_SSH_HOST=192.168.1.1
ROUTER_SSH_PORT=22           # 部分固件 root SSH 为 54133，按实际填写
ROUTER_SSH_USER=root
ROUTER_SSH_PASSWORD=...
ROUTER_AGENT_HUB_URL=http://192.168.1.100:58443
```

状态查询：`GET /api/router/agent/selfheal/status`（需 APP_TOKEN）。
未启用时会如实回报 `disabledReason`，不会静默跳过。

## 7. 数据与备份

- 全部状态在 `./data`（SQLite `labprobe.db` + 各 JSON），备份该目录即可。
- `./config` 存放 Hub 自身的配置文件；路由器凭据加密存储于 `./data`。
- 升级：`docker load` 新镜像 → 改 `compose.yaml` 的 image 标签 → `docker compose up -d`。
