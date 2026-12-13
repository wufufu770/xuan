# 部署

玄览支持两种部署形态，共享同一份代码与同一套后端。

## 目录速览

| 文件 | 用途 |
| --- | --- |
| `docker-compose.yml` | 统一 Docker 模式（推荐）：nginx + web + worker + scheduler + mongodb + rabbitmq |
| `docker-compose.infrastructure.yml` | systemd 模式：仅 MongoDB + RabbitMQ（arl-infra.service） |
| `Dockerfile.nginx` | 前端多阶段构建镜像（服务器无需 Node） |
| `nginx.conf` | 容器 nginx 站点配置（托管新前端 + 反代 API） |
| `nginx-systemd.conf` | systemd 模式宿主 nginx 站点配置 |
| `install.sh` | systemd 模式安装/升级脚本 |
| `manage.sh` | systemd 模式启停/日志/凭据查看 |
| `credentials.env.example` | 凭据模板（复制为 credentials.env / /etc/arl/credentials.env） |
| `docker-compose.dev.yml` | 本机开发栈（含 Vite 热更前端） |
| `nginx.dev.conf` | 本机开发栈 nginx（详见下文「开发栈」） |
| `dev-config.yaml` | 开发栈应用配置（含 config.yaml 挂载） |
| `dev-credentials.env` | 开发栈凭据（不入 git） |
| | |

## 统一 Docker 模式（推荐）

```bash
# 1. 准备凭据
cp deploy/credentials.env.example deploy/credentials.env
vim deploy/credentials.env        # 填入真实值，chmod 600

# 2. 生产配置
cp app/config.yaml.template deploy/config.yaml
vim deploy/config.yaml            # 至少填好 MongoDB / RabbitMQ / ARL_API_KEY

# 3. 构建并启动（--env-file 必须带，${VAR} 插值依赖它）
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build

# 4. 首次启动 mongo-init.js 会按凭据建库建号，管理员账号随 seed 流程创建
```

- 入口 `http://<host>:5003`，前端为新的 React SPA，API 反代到 web 容器。
- 旧页面自动 301：`/report.html → /#/reports`、`/engine_graph.html → /#/runtime`、
  `/session_pool.html → /#/sessions`、`/appdl.html → /#/enterprise`、`/console.html → /`。
- 数据都在命名卷里：`arl_mongodb_data / arl_rabbitmq_data / arl_logs /
  arl_session_pool / arl_poc_library`（nuclei 模板库）。
- 升级：`docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build`

### 环境变量插值提醒（重要）

compose 文件里的 `${VAR}` 只认 `--env-file` / shell 环境；
服务配置里的 `env_file:` 只把变量注入容器进程，不做插值。
漏带 `--env-file` 时 MongoDB/RabbitMQ 会拿到空密码并初始化错误凭据，
之后即使补上也需要删卷重建（参考 dev 栈的教训：RabbitMQ 卷先于凭据初始化会让 worker 反复重启）。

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

## 开发栈

```bash
# 基础设施 + 应用 + nginx（web/dist 不参与，前端走 Vite :5173 热更）
docker compose -f deploy/docker-compose.dev.yml --env-file deploy/dev-credentials.env up -d
# 前端热更
cd web && npm run dev
```

- nginx :5003 反代 API 到 web 容器；
- 新前端 `http://127.0.0.1:5173`（Vite 代理 /api → :5003）。
- 后端代码改动需要重建镜像：`docker compose ... build web worker scheduler && up -d ...`
  （代码烧进镜像，无 bind mount；nginx 会在 web 重建后缓存旧 DNS，必要时 `docker restart arl_dev_nginx`）。
- 模板库卷 `arl_dev_poc_library` 跨容器重建持久化 nuclei 模板文件（教训：之前模板写在容器层，重建即丢）。
- 测试基础设施：worker 服务的网络别名 + extra_hosts 提供 `xlanl-e2e-marker2.dev` → worker 自身:80，
  用于 POC 扫描 E2E 的必命中靶场（详见 POC 库页面的试跑功能）。

## 凭据与配置边界

- `deploy/credentials.env` / `/etc/arl/credentials.env`：账号密码类，600 权限，不入 git。
- `deploy/config.yaml`（生产）与 `dev-config.yaml`（开发）是应用配置（外部 API key 等），
  同样不入 git；仓库只有 `app/config.yaml.template`。
- 禁止提交：真实 config.yaml、blackdomain_local.txt、arl-local-patches.sh。
