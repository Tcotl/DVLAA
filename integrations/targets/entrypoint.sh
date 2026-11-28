#!/bin/sh
# 模拟目标服务入口。
#
# 容器以 root 启动时，这里只做一件事：把 runtime 目录（保存各题 Flag 与内部令牌的
# 0600 状态文件）的属主对齐到目标运行用户，随后降权运行服务。控制台以安装用户的
# 身份只读挂载同一目录，两边身份一致才能读到状态文件；显式指定非 root 运行用户时，
# 服务进程自身不保留任何能力。
set -eu

runtime="${AWDP_NATIVE_RUNTIME_DIR:-/app/runtime}"
mkdir -p "$runtime"

if [ "$(id -u)" = "0" ]; then
  run_uid="${AWDP_NATIVE_UID:-0}"
  run_gid="${AWDP_NATIVE_GID:-0}"
  chown -R "$run_uid:$run_gid" "$runtime"
  if [ "$run_uid" != "0" ]; then
    # 运行用户通常是宿主机安装用户的 uid，镜像里没有对应账号，因此清空附加组而不是 --init-groups。
    exec setpriv --reuid="$run_uid" --regid="$run_gid" --clear-groups python /app/target_server.py
  fi
fi

exec python /app/target_server.py
