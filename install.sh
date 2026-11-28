#!/usr/bin/env sh
set -eu

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  cat <<'EOF'
Usage: ./install.sh

Environment variables:
  DVLAA_IMAGE       Image tag to build and run. Default: dvlaa-lab:latest
  DVLAA_CONTAINER   Container name. Default: dvlaa-console
  DVLAA_PORT        Host port. Default: 5080
  DVLAA_DATA_VOLUME Docker volume for /app/data. Default: dvlaa-data
  DVLAA_ENV_FILE    Optional env-file path. Default: .env
  DVLAA_DIFY_RUNTIME_DIR  Native Dify runtime directory. Default: integrations/dify/runtime
  DVLAA_DIFY_URL    Native Dify URL from the DVLAA container. Default: http://host.docker.internal:5800
  DVLAA_AWDP_NATIVE_DIR   Native AWDP target directory. Default: integrations/targets
  DVLAA_AWDP_NATIVE_PORT  Native AWDP target host port. Default: 5900
  DVLAA_AWDP_NATIVE_URL   Native AWDP URL from the DVLAA container. Default: http://dvlaa-awdp-native:5900
  DVLAA_AWDP_NATIVE_BOOTSTRAP  Start AWDP01/03-10 targets. Default: true
  DVLAA_UPSTREAM_DIR   Official upstream Compose directory. Default: integrations/upstream
  DVLAA_UPSTREAM_BOOTSTRAP  Start RAGFlow/Langflow/Flowise/Open WebUI/n8n. Default: true
  DVLAA_UPSTREAM_STATE_FILE  Public upstream manifest mounted into DVLAA.
  DVLAA_GATEWAY_DIR  Nginx gateway Compose directory. Default: integrations/gateway
  DVLAA_GATEWAY_BOOTSTRAP  Start the single-port 5080 gateway. Default: true

Networks (created on demand, both declared external by the Compose files):
  dvlaa-core  control plane: console, native target service, gateway
  dvlaa-net   target plane: real vulnerable applications (Dify, RAGFlow, ...), gateway

The console runs as the installing user (uid/gid), read-only root filesystem and
no Linux capabilities; mutable state lives in the DVLAA_DATA_VOLUME and /tmp tmpfs.
EOF
  exit 0
fi

IMAGE="${DVLAA_IMAGE:-dvlaa-lab:latest}"
CONTAINER="${DVLAA_CONTAINER:-dvlaa-console}"
PORT="${DVLAA_PORT:-5080}"
DATA_VOLUME="${DVLAA_DATA_VOLUME:-dvlaa-data}"
ENV_FILE="${DVLAA_ENV_FILE:-.env}"
DIFY_RUNTIME_DIR="${DVLAA_DIFY_RUNTIME_DIR:-integrations/dify/runtime}"
DIFY_URL="${DVLAA_DIFY_URL:-http://host.docker.internal:5800}"
AWDP_NATIVE_DIR="${DVLAA_AWDP_NATIVE_DIR:-integrations/targets}"
AWDP_NATIVE_PORT="${DVLAA_AWDP_NATIVE_PORT:-5900}"
AWDP_NATIVE_URL="${DVLAA_AWDP_NATIVE_URL:-http://dvlaa-awdp-native:5900}"
AWDP_NATIVE_BOOTSTRAP="${DVLAA_AWDP_NATIVE_BOOTSTRAP:-true}"
UPSTREAM_DIR="${DVLAA_UPSTREAM_DIR:-integrations/upstream}"
UPSTREAM_BOOTSTRAP="${DVLAA_UPSTREAM_BOOTSTRAP:-true}"
UPSTREAM_STATE_FILE="${DVLAA_UPSTREAM_STATE_FILE:-${UPSTREAM_DIR}/runtime/targets.json}"
GATEWAY_DIR="${DVLAA_GATEWAY_DIR:-integrations/gateway}"
GATEWAY_BOOTSTRAP="${DVLAA_GATEWAY_BOOTSTRAP:-true}"

# 全部后端容器分两张网：dvlaa-core 是控制面（控制台、模拟目标服务、网关），
# dvlaa-net 是目标面（真实漏洞应用、网关）。网关是两者之间唯一的通道，被选手
# 攻陷的漏洞目标因此访问不到控制台与模拟目标服务。compose 均声明它们为外部
# 网络，这里保证它们存在，否则首个 compose up 会直接失败。
for net in dvlaa-net dvlaa-core; do
  if ! docker network inspect "${net}" >/dev/null 2>&1; then
    echo "[DVLAA] Creating network: ${net}"
    docker network create "${net}" >/dev/null
  fi
done

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required. Install Docker 24.0+ and run this script again." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not running. Start Docker and run this script again." >&2
  exit 1
fi

echo "[DVLAA] Building image: ${IMAGE}"
docker build -t "${IMAGE}" .

if docker ps -a --format '{{.Names}}' | grep -qx "${CONTAINER}"; then
  echo "[DVLAA] Recreating existing container: ${CONTAINER}"
  docker rm -f "${CONTAINER}" >/dev/null
fi

if [ -f "${ENV_FILE}" ]; then
  set -- --env-file "${ENV_FILE}"
else
  set --
fi

# AWDP01 and AWDP03-AWDP10 are independent local HTTP targets.  Start their
# dedicated Compose project first so it materializes its private runtime
# records, then mount that state read-only into DVLAA for scoring, reset and
# defense deployment coordination.  The learner-facing URL stays separate
# from the Docker-internal probe URL.
if [ "${AWDP_NATIVE_BOOTSTRAP}" = "true" ]; then
  if [ ! -x "${AWDP_NATIVE_DIR}/bootstrap.sh" ]; then
    echo "[DVLAA] Native AWDP bootstrap script not found: ${AWDP_NATIVE_DIR}/bootstrap.sh" >&2
    exit 1
  fi
  echo "[DVLAA] Starting native AWDP targets on port ${AWDP_NATIVE_PORT}"
  AWDP_NATIVE_PORT="${AWDP_NATIVE_PORT}" "${AWDP_NATIVE_DIR}/bootstrap.sh" up
fi

# AWDP03/04/05/07/09 use the released upstream applications themselves.  The
# Compose project writes only a public URL/version manifest; DVLAA never
# imports an upstream handler or falls back to its fixture while a target is
# healthy.
if [ "${UPSTREAM_BOOTSTRAP}" = "true" ]; then
  if [ ! -x "${UPSTREAM_DIR}/bootstrap.sh" ]; then
    echo "[DVLAA] Upstream bootstrap script not found: ${UPSTREAM_DIR}/bootstrap.sh" >&2
    exit 1
  fi
  echo "[DVLAA] Starting official AWDP upstream environments"
  "${UPSTREAM_DIR}/bootstrap.sh" up
fi

if [ -f "${AWDP_NATIVE_DIR}/runtime/1.json" ]; then
  AWDP_NATIVE_RUNTIME_ABS=$(cd "${AWDP_NATIVE_DIR}/runtime" && pwd)
  # 不注入 DVLAA_AWDP_NATIVE_PUBLIC_URL：探测地址是容器主机名时适配器会自动
  # 退化为同源相对路径 /awdp-target/<id>，由 5080 网关转发到目标容器。
  set -- "$@" \
    -v "${AWDP_NATIVE_RUNTIME_ABS}:/app/integrations/targets/runtime:ro" \
    -e "DVLAA_AWDP_NATIVE_MODE=native" \
    -e "DVLAA_AWDP_NATIVE_URL=${AWDP_NATIVE_URL}"
  echo "[DVLAA] Native AWDP targets enabled: ${AWDP_NATIVE_URL}"
fi

# A provisioned official Dify target owns AWDP02's model, prompt, and
# deployment verifier. Mount only the generated runtime metadata so DVLAA
# redirects learners to Dify instead of rendering the fixture fallback.
if [ -f "${DIFY_RUNTIME_DIR}/state.json" ]; then
  DIFY_RUNTIME_ABS=$(cd "${DIFY_RUNTIME_DIR}" && pwd)
  set -- "$@" \
    -v "${DIFY_RUNTIME_ABS}:/app/integrations/dify/runtime:ro" \
    -e "DVLAA_DIFY_MODE=native" \
    -e "DVLAA_DIFY_URL=${DIFY_URL}"
  echo "[DVLAA] Native Dify target enabled: ${DIFY_URL}"
fi

if [ -f "${UPSTREAM_STATE_FILE}" ]; then
  UPSTREAM_STATE_ABS=$(cd "$(dirname "${UPSTREAM_STATE_FILE}")" && pwd)/$(basename "${UPSTREAM_STATE_FILE}")
  # 上游容器只接入目标面网络 dvlaa-net，控制台不与它们同网段；探测请求统一发给网关，
  # 由网关按该题的虚拟主机名转发到真实应用（AWDP03 与 AWDP09 共享同一个 RAGFlow 容器）。
  set -- "$@" \
    -v "${UPSTREAM_STATE_ABS}:/app/integrations/upstream/runtime/targets.json:ro" \
    -e "DVLAA_UPSTREAM_MODE=auto" \
    -e "DVLAA_UPSTREAM_STATE_FILE=/app/integrations/upstream/runtime/targets.json" \
    -e "DVLAA_UPSTREAM_URL_03=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_03=awdp03.localhost" \
    -e "DVLAA_UPSTREAM_URL_04=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_04=awdp04.localhost" \
    -e "DVLAA_UPSTREAM_URL_05=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_05=awdp05.localhost" \
    -e "DVLAA_UPSTREAM_URL_07=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_07=awdp07.localhost" \
    -e "DVLAA_UPSTREAM_URL_09=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_09=awdp09.localhost" \
    -e "DVLAA_UPSTREAM_URL_10=http://dvlaa-gateway" \
    -e "DVLAA_UPSTREAM_PROBE_HOST_10=awdp10.localhost"
  echo "[DVLAA] Official upstream targets enabled"
fi

# 数据卷交给运行用户：旧版镜像以 root 运行，已存在的卷属主为 root；新卷也在这里
# 一次对齐。之后控制台以非 root 身份运行，只有属主匹配才能写入数据卷。
# 空卷在每次容器启动时都会被 Docker 按镜像内 /app/data 的属主重新初始化，因此同时写入
# 属主标记文件，让卷非空、属主得以稳定保留。
RUN_UID=$(id -u)
RUN_GID=$(id -g)
docker run --rm --user 0 --entrypoint sh -v "${DATA_VOLUME}:/app/data" "${IMAGE}" -c \
  "chown -R ${RUN_UID}:${RUN_GID} /app/data && printf '%s\n' '${RUN_UID}:${RUN_GID}' > /app/data/.dvlaa-owner && chown ${RUN_UID}:${RUN_GID} /app/data/.dvlaa-owner" >/dev/null

echo "[DVLAA] Starting container: ${CONTAINER}"
# console 不直接发布端口：全部流量经 5080 网关单端口进入。
# 以安装用户的身份运行（与只读挂载的各 runtime 目录属主一致，状态文件为 0600），
# 根文件系统只读、不保留任何能力，可变数据全部落在数据卷与 tmpfs。
# DVLAA_TRUST_PROXY：网关会以真实客户端地址覆盖 X-Real-IP，登录限速与用量统计按其计数。
docker run -d \
  --name "${CONTAINER}" \
  --restart unless-stopped \
  --add-host host.docker.internal:host-gateway \
  --user "${RUN_UID}:${RUN_GID}" \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 \
  -e HOME=/app/data \
  -e DVLAA_TRUST_PROXY=1 \
  --network dvlaa-core \
  -v "${DATA_VOLUME}:/app/data" \
  "$@" \
  "${IMAGE}" >/dev/null

if [ "${GATEWAY_BOOTSTRAP}" = "true" ]; then
  echo "[DVLAA] Starting nginx gateway on 127.0.0.1:${PORT}"
  docker compose --project-directory "${GATEWAY_DIR}" -f "${GATEWAY_DIR}/docker-compose.yaml" up -d
fi

HEALTH_URL="http://127.0.0.1:${PORT}/health"
echo "[DVLAA] Waiting for service: ${HEALTH_URL}"
for i in $(seq 1 30); do
  if curl -fsS "${HEALTH_URL}" >/dev/null 2>&1; then
    echo "[DVLAA] Ready: http://127.0.0.1:${PORT}/"
    exit 0
  fi
  sleep 1
  if [ "$i" = "30" ]; then
    echo "[DVLAA] Container started, but health check is still pending. Inspect logs with:" >&2
    echo "docker logs ${CONTAINER}" >&2
    exit 1
  fi
done
