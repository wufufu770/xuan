# 部署

玄览支持两种部署形态，共享同一份代码与同一套后端。

## 目录速览

| 文件 | 用途 |
| --- | --- |
| `docker-compose.yml` | 统一 Docker 模式（推荐）：nginx + web + worker + scheduler + mongodb + rabbitmq + dnsproxy |
| `docker-compose.infrastructure.yml` | systemd 模式：仅 MongoDB + RabbitMQ（arl-infra.service） |
| `Dockerfile.nginx` | 前端多阶段构建镜像（服务器无需 Node） |
| `Dockerfile.dnsproxy` | 栈内 DoH 解析器镜像（应对网关 DNS 劫持环境，见下文） |
| `fetch-dnsproxy.sh` | 下载 dnsproxy 二进制到 tools/（构建 dnsproxy 镜像前先执行） |
| `resolvers_local.txt` | 扫描器解析器列表（指向栈内 dnsproxy 静态 IP），挂载进 worker |
| `nginx.conf` | 容器 nginx 站点配置（托管新前端 + 反代 API） |
| `nginx-systemd.conf` | systemd 模式宿主 nginx 站点配置 |
| `install.sh` | systemd 模式安装/升级脚本 |
| `manage.sh` | systemd 模式启停/日志/凭据查看 |
| `credentials.env.example` | 凭据模板（复制为 credentials.env / /etc/arl/credentials.env） |
| | |

## DNS：栈内 dnsproxy（网关 DNS 劫持环境必读）

部分 NAT 网关 / 透明代理会把**所有明文 UDP 53 应答改写为 fake-ip（198.18.0.0/16）**——
即使直连 223.5.5.5 等公共解析器也拿不到真实 IP，并且任何随机子域都能"解析成功"，
触发泛解析误判。如果你的部署环境存在此类劫持（表现为 `dig` 大量随机子域返回 198.18.x.x），
对策：

- compose 栈内置 `dnsproxy` 容器（静态 IP `172.31.0.53`），用 DoH(443/TLS)
  转发 AliDNS/doh.pub，网关改不了 TLS 内的应答；二进制不进 git，
  构建前先 `bash deploy/fetch-dnsproxy.sh`（下载到 `tools/dnsproxy-linux-amd64`）。
- web/worker/scheduler 通过 `dns: [172.31.0.53]` 走栈内解析；
  应用内 dnspython（get_ip 等）随 /etc/resolv.conf 自动受益。
- puredns/dnsx/massdns 直连解析器 IP，不走 resolv.conf，因此
  config.yaml 里 `PUREDNS_RESOLVERS / PUREDNS_TRUSTED_RESOLVERS /
  DNSX_RESOLVERS` 指到挂载的 `resolvers_local.txt`（内容 172.31.0.53）。
- 宿主机系统级 DNS 不做改动；在宿主机上手工验证用 DoH：
  `curl 'https://223.5.5.5/resolve?name=example.com&type=A'`。
- 无劫持的环境可以不启用 dnsproxy：从 compose 里去掉该服务并把上述解析器
  配置改回公共解析器即可。

## 统一 Docker 模式（推荐）

```bash
# 1. 准备凭据
cp deploy/credentials.env.example deploy/credentials.env
vim deploy/credentials.env        # 填入真实值，chmod 600

# 2. 生产配置
cp app/config.yaml.template deploy/config.yaml
vim deploy/config.yaml            # 至少填好 MongoDB / RabbitMQ / ARL_API_KEY

# 3. 栈内 DoH 解析器二进制（仅 DNS 劫持环境必需，见「DNS：栈内 dnsproxy」）
bash deploy/fetch-dnsproxy.sh   # 下载到 tools/dnsproxy-linux-amd64

# 4. 构建并启动（--env-file 必须带，${VAR} 插值依赖它）
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build

# 5. 首次启动 mongo-init.js 会按凭据建库建号，管理员账号随 seed 流程创建
```

- 入口 `http://<host>:5003`，前端为 React SPA，API 反代到 web 容器。
- 旧页面自动 301：`/report.html → /#/reports`、`/engine_graph.html → /#/runtime`、
  `/session_pool.html → /#/sessions`、`/appdl.html → /#/enterprise`、`/console.html → /`。
- 数据都在命名卷里：`arl_mongodb_data / arl_rabbitmq_data / arl_logs /
  arl_session_pool / arl_poc_library`（nuclei 模板库）。
- 升级：`docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build`

### 环境变量插值提醒（重要）

compose 文件里的 `${VAR}` 只认 `--env-file` / shell 环境；
服务配置里的 `env_file:` 只把变量注入容器进程，不做插值。
漏带 `--env-file` 时 MongoDB/RabbitMQ 会拿到空密码并初始化错误凭据，
之后即使补上也需要删卷重建。

## systemd 模式（保留）

应用（web/worker/scheduler）直接跑在宿主机，MongoDB/RabbitMQ 仍由 docker compose 承载：

```bash
sudo bash deploy/install.sh            # 首次安装或升级（含前端构建）
sudo bash deploy/install.sh --skip-build   # 仅更新后端，跳过前端构建
sudo /opt/ARL/deploy/manage.sh start   # 启动：infra → web/scheduler → 7 个 worker 实例
sudo /opt/ARL/deploy/manage.sh status  # 健康检查 + 阶段健康汇总
```

- 单元：`arl-infra / arl-web / arl-scheduler / arl-worker@{main,github,heavy,heavy-full,post,post-retry,collision}`。
- 前端由宿主 nginx 托管 `/opt/ARL/web/dist`（站点配置 `deploy/nginx-systemd.conf`）。
- 凭据在 `/etc/arl/credentials.env`，应用配置在 `/opt/ARL/app/config.yaml`。
- 会话窗口 noVNC 由浏览器直连 6100-6102 端口，不经 nginx。

## 凭据与配置边界

- `deploy/credentials.env` / `/etc/arl/credentials.env`：账号密码类，600 权限，不入 git。
- `deploy/config.yaml` 是应用配置（外部 API key 等），同样不入 git；
  仓库只有 `app/config.yaml.template`。
- 禁止提交：真实 config.yaml、blackdomain_local.txt、任何含密钥的本地补丁脚本。
