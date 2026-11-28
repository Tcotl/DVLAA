# DVLAA 统一入口网关（5080）

全部环境只通过 `127.0.0.1:5080` 暴露，按 Host 头（虚拟主机）路由，不再向宿主机发布其他端口。

## 路由表

| Host | 后端 | 说明 |
|---|---|---|
| `localhost` / `127.0.0.1` / `dvlaa.localhost` | dvlaa-console:5000 | DVLAA 控制台（登录墙） |
| `awdp02/06/08.localhost` | dvlaa-dify-nginx-1:80 | 真实 Dify 1.9.2 |
| `awdp03/09.localhost` | dvlaa-upstream-ragflow-1:9380 | 真实 RAGFlow（停止时回退 native 模拟目标） |
| `awdp04.localhost` | dvlaa-upstream-langflow-1:7860 | 真实 Langflow（同上回退） |
| `awdp05.localhost` | dvlaa-upstream-flowise-1:3005 | 真实 Flowise（同上回退） |
| `awdp07.localhost` | dvlaa-upstream-open-webui-1:8080 | 真实 Open WebUI（同上回退） |
| `awdp10.localhost` | dvlaa-upstream-n8n-1:5678 | 真实 n8n（同上回退） |
| `awdp01.localhost` | dvlaa-awdp-native:5900 | 本地案例模拟目标 |
| 同源路径 `/awdp-target/<id>/` | dvlaa-awdp-native:5900 | 模拟目标页面与产品 API（请求体上限 2 MB） |

`*.localhost` 在 macOS / Linux 上默认解析到 127.0.0.1；如浏览器不解析，把对应域名写入 /etc/hosts。

## 网络划分

后端容器分布在两张外部网络上，网关同时接入两者，是控制面与漏洞目标之间唯一的通道：

| 网络 | 用途 | 接入的容器 |
|---|---|---|
| `dvlaa-core` | 控制面 | 网关、控制台 `dvlaa-console`、模拟目标 `dvlaa-awdp-native` |
| `dvlaa-net` | 目标面 | 网关、真实漏洞应用（Dify / RAGFlow / Langflow / Flowise / Open WebUI / n8n）及其依赖 |

AWDP 的真实漏洞应用是供选手攻击的，一旦被攻陷，容器内只能像浏览器一样经网关访问控制台，无法直连控制台或模拟目标服务。控制台探测真实应用时同样经网关：`install.sh` 把 `DVLAA_UPSTREAM_URL_NN` 指向 `http://dvlaa-gateway`，并用 `DVLAA_UPSTREAM_PROBE_HOST_NN` 指明该题的虚拟主机名；经网关的探测只把 2xx 视为存活，真实应用停止时网关回退到模拟目标返回的 4xx 不会被误判为“真实轨已启用”。

## 访问限制

- 控制台默认站点只响应已知主机名（`localhost`、`dvlaa.localhost`）与 IP 字面量访问，其他域名一律直接断开连接（`return 444`），用于阻断 DNS 重绑定把恶意页面与控制台变成同源。需要通过自有域名访问时，把域名同时加入 `nginx.conf` 里的 `map $host $console_host_rejected` 白名单（置为 `0`）与控制台 `server` 块的 `server_name`。
- 网关以 `X-Real-IP` 把真实客户端地址传给控制台；`install.sh` 启动控制台时设置 `DVLAA_TRUST_PROXY=1`，登录限速与用量统计按该地址计数。控制台只能经网关访问，客户端自带的 `X-Real-IP` 会被网关覆盖。
- 模拟目标路径 `/awdp-target/` 的请求体上限为 2 MB（目标服务自身再限制到 256 KB），其余路径保持 200 MB。

## 容器加固与镜像

- 网关镜像固定为 `nginx:<版本>@sha256:<摘要>`，升级时同步修改版本与摘要，摘要可用 `docker buildx imagetools inspect nginx:<版本>` 获取。
- 根文件系统只读，仅保留官方入口脚本以 root 启动主进程并降权 worker 所需的四个能力（`CHOWN`、`SETGID`、`SETUID`、`NET_BIND_SERVICE`），启用 `no-new-privileges`，缓存 / pid / 临时目录放在 tmpfs。

## 双轨制

- **默认模拟链路**：题目页 `/awdp-web/<id>/` 在真实环境停止时回退到 fixture / native 模拟目标（漏洞链路完整复刻，秒开零负担）。
- **真实复现环境**：真实应用由各集成目录的 `bootstrap.sh up` 启动（`integrations/upstream`、`integrations/dify`），`install.sh` 默认也会拉起。控制台默认**不挂载 docker.sock**（挂载等同于把宿主机 root 交给控制台），因此题目页的「启动真实复现环境」按钮在没有 docker.sock 的部署里只给出手动启动指引；确需该按钮时由运维自行评估后挂载 `/var/run/docker.sock`。
- 网关对上游 502/503/504 自动回退 native 模拟目标（`nginx.conf` 中的 `error_page` + `map $host $native_challenge_root`），学员不会看到裸 502。

## 运维

- 两张网络均声明为外部网络，`install.sh` 会自动创建；手工 `docker compose up` 前先执行 `docker network create dvlaa-core` 与 `docker network create dvlaa-net`。
- 修改 `nginx.conf` 后：`docker exec dvlaa-gateway nginx -t && docker exec dvlaa-gateway nginx -s reload`
- 网关用 Docker DNS（`resolver 127.0.0.11`）+ 变量 proxy_pass，目标容器未启动不影响网关自身启动。
- `proxy_redirect` 只改写容器名/回环形式的内部绝对地址，指向 `awdpNN.localhost` 的跨主机重定向原样保留。
