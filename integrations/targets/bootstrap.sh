#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: ./bootstrap.sh [up|down|config|health|reset ID]

The native target service is a separate local HTTP process.  It exposes
AWDP01 and AWDP03-AWDP10 at /challenge/<id>; AWDP02 stays on integrations/dify.

  up       Build and start the service (dvlaa-core 内容器，不发布宿主机端口)
  down     Stop the local service without deleting runtime state
  config   Render the Compose configuration
  health   Probe the service and list available challenge targets
  reset ID Rotate one target's local Flag and business records

容器在 dvlaa-core 内监听 5900，浏览器经 5080 网关的 /awdp-target/<id> 访问。
DVLAA 适配器通过 DVLAA_AWDP_NATIVE_URL（默认 http://dvlaa-awdp-native:5900）探测。
服务进程默认以当前用户的 uid/gid 运行（可用 AWDP_NATIVE_UID / AWDP_NATIVE_GID 覆盖），
与只读挂载 runtime 的控制台保持同一身份。
EOF
}

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required for Compose startup. Run python3 target_server.py for a dependency-free local process." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not running." >&2
  exit 1
fi

compose() {
  # 未显式指定时服务以当前用户身份运行；runtime 下的状态文件为 0600，
  # 只读挂载它的控制台必须使用同一身份才能读取。
  AWDP_NATIVE_UID=${AWDP_NATIVE_UID:-$(id -u)} \
  AWDP_NATIVE_GID=${AWDP_NATIVE_GID:-$(id -g)} \
  docker compose --project-directory "$ROOT" -f "$ROOT/docker-compose.yaml" "$@"
}

command_name=${1:-up}
case "$command_name" in
  -h|--help|help) usage; exit 0 ;;
  up)
    mkdir -p runtime; chmod 700 runtime
    # 旧版部署以 root 写入的状态文件当前用户读不到，提示一次性修正属主。
    if [ "$(id -u)" != "0" ] && [ -n "$(find runtime -maxdepth 1 ! -user "$(id -u)" -print -quit 2>/dev/null)" ]; then
      echo "runtime 下存在其他用户（多为旧版 root 容器）写入的文件，请先执行：" >&2
      echo "  sudo chown -R $(id -u):$(id -g) $ROOT/runtime" >&2
      exit 1
    fi
    compose up -d --build ;;
  down) compose down ;;
  config) compose config ;;
  health) "$ROOT/healthcheck.sh" ;;
  reset)
    id=${2:-}
    case "$id" in 1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16|17|18|19|20|21|22|23|24|25|26|27|28|29|30) : ;; *) echo "reset requires challenge ID 1-30" >&2; exit 2 ;; esac
    # 重置接口只接受控制台持有的内部令牌（保存在该题的运行时状态文件中）。
    token=$(python3 - "$ROOT/runtime/${id}.json" <<'PY'
import json, sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8")).get("internal_token", ""))
except Exception:
    print("")
PY
)
    if [ -z "$token" ]; then
      echo "reset 找不到 ${id} 的内部令牌：请先启动目标服务生成 runtime/${id}.json" >&2
      exit 2
    fi
    curl -fsS -X POST -H "X-DVLAA-Internal: ${token}" \
      "${AWDP_NATIVE_RESET_URL:-http://127.0.0.1:${GATEWAY_PORT:-5080}}/awdp-target/${id}/api/reset"
    printf '\n'
    ;;
  *) usage >&2; exit 2 ;;
esac
