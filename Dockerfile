# LabProbe Hub — 生产镜像
#
# 构建方式对齐已上线镜像 v0.14.2 的实际构建历史（Router Core v1 架构）。
# 模块通过通配符整体复制，不再使用手写允许清单：历史上正是手写清单漏掉
# child_guard_service.py，导致镜像缺少文件、容器每次启动即崩。
# 构建期由 scripts/docker_preflight.py 解析入口文件的真实 import，
# 缺模块直接失败，而不是让镜像带着缺陷出厂。
FROM python:3.12-slim-bookworm

ARG TARGETARCH
ARG TARGETOS

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=58443 \
    CONFIG_DIR=./config \
    DATA_DIR=./data \
    BACKUPS_DIR=./backups \
    LOGS_DIR=./logs \
    UPDATE_REPOSITORY_DIR=/app/update-repository \
    CONFIG_PATH=./config/config.yaml

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates iproute2 nginx \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && rm -rf /root/.cache/pip

# 源码：根目录全部模块 + 三个包目录 + 运维脚本
COPY *.py /app/
COPY router /app/router
COPY router_core /app/router_core
COPY assistant /app/assistant
COPY tools/repair_device_history.py /app/tools/repair_device_history.py
COPY scripts/repair_storage.py /app/scripts/repair_storage.py
COPY scripts/docker_preflight.py /app/scripts/docker_preflight.py
COPY scripts/labprobe-install.sh /app/agent/install.sh

RUN python -m compileall -q /app \
    && find /app -type d -name __pycache__ -prune -exec rm -rf {} + \
    && mkdir -p /app/data /app/config /app/backups /app/logs /app/scripts /app/update-repository/agent \
    && chmod 755 /app/scripts/repair_storage.py /app/agent/install.sh

# 构建期自检：入口文件引用的模块必须全部存在（缺一即失败）
RUN python /app/scripts/docker_preflight.py /app

# 产品级启动补丁与功能模块：镜像自带一份，容器启动时由 CMD 注入。
# 部署方若在 compose 中挂载宿主 /patches，则覆盖此副本（便于本地改动）。
COPY patches/ /patches/

EXPOSE 58443

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null || exit 1

CMD ["sh", "-c", "python3 /patches/apply_tunnel.py; python3 /patches/apply.py; exec python /app/hub_entry.py"]
