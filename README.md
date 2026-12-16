# 玄览 Xuan · 资产侦察平台

> 一站式互联网资产收集、指纹识别、敏感信息发现与持续监控平台。
> 基于开源项目 [ARL（Asset Reconnaissance Lighthouse）](https://github.com/TophantTechnology/ARL) v2.x 深度重构，前端全量重写。

![version](https://img.shields.io/badge/version-v3.0.0-blue)
![platform](https://img.shields.io/badge/platform-linux-lightgrey)
![docker](https://img.shields.io/badge/deploy-docker%20compose-2496ED)

---

## 一、项目介绍

玄览是一个面向授权安全评估场景的**资产侦察平台（ASM, Attack Surface Management）**，
覆盖从目标输入到持续监控的完整工作流：

### 核心能力

| 模块 | 说明 |
| --- | --- |
| **任务引擎** | 域名 / IP / 站点多形态任务；子域爆破（多词典 + 递归爆破 + DNS 反馈变异）、端口扫描（naabu）、站点探活、站点截图 |
| **指纹识别** | 内置 32 组敏感规则引擎 + 人工指纹规则（body/title/header/icon_hash，YAML 批量导入导出）+ 命中统计 |
| **敏感信息发现** | 敏感接口分析引擎（21 类风险标签、风险评分、置信度、CSV 导出）、GitHub 泄露监控（关键词计划任务）、Web 信息收集（WIH） |
| **持续监控** | 资产组（scope）管理、定时计划任务、监控资产变化历史（域名/端口/站点/标题/证书临期多维 diff）、变化告警（钉钉/飞书/企微/邮件/Webhook） |
| **会话池** | 有头浏览器人工登录 → 加密入池 → 静默抓取与自动续期（风鸟等需要登录态的数据源） |
| **平台 Agent** | 对话式任务操作 + 对外 MCP 服务（9 个工具，供外部 AI 客户端接入） |
| **企业空间** | 风鸟集团台账、供应链反查（FOFA/Hunter/Quake 测绘引擎凭证自管） |
| **运行时** | 队列/worker/调度健康视图、任务阶段执行图、平台能力自检 |
| **多用户** | admin/operator/auditor 三角色 RBAC、API Token、操作审计 |

### 技术栈

- 后端：Python / Flask + Celery + MongoDB
- 前端：React 18 + TypeScript + Vite（SPA 全量重写）
- 扫描工具链：httpx / naabu / puredns / dnsx / alterx / ffuf / katana / nuclei（栈内置）
- 交付：Docker Compose 一键部署 / systemd 双形态

## 二、部署环境

### 硬件与系统要求

| 项 | 最低 | 推荐 |
| --- | --- | --- |
| 操作系统 | Linux（x86_64，已在 Ubuntu 22.04+ 验证） | Ubuntu 22.04 / Debian 12 |
| CPU | 4 核 | 8 核+ |
| 内存 | 8 GB | 16 GB+（全功能扫描） |
| 磁盘 | 40 GB | 100 GB+ SSD |
| 软件 | Docker 24+ & Docker Compose v2 | 同左 |
| 网络 | 可访问公网 DNS（扫描目标需授权） | 独立网段，避免与生产混部 |

> Docker 服务器无需安装 Node.js：前端由 `Dockerfile.nginx` 多阶段构建。

### 部署形态

1. **统一 Docker 模式（推荐）**：nginx + web + worker + scheduler + mongodb + rabbitmq + dnsproxy 一键起。
2. **systemd 模式**：应用跑宿主机，MongoDB/RabbitMQ 由 compose 承载（见 `deploy/README.md`）。

快速开始（详见 [deploy/README.md](deploy/README.md)）：

```bash
git clone https://github.com/wufufu770/xuan.git
cd xuan
cp deploy/credentials.env.example deploy/credentials.env && vim deploy/credentials.env   # 填入凭据，chmod 600
cp app/config.yaml.template deploy/config.yaml && vim deploy/config.yaml                 # 填好 MongoDB/RabbitMQ/ARL_API_KEY
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build
# 访问 http://<host>:5003
```

## 三、操作手册

### 3.1 登录与账户

- 浏览器打开 `http://<host>:5003`，使用 `credentials.env` 中 `ARL_ADMIN_USER / ARL_ADMIN_PASSWORD` 登录。
- 「用户管理」页可添加 operator / auditor 账号、禁用账号（禁用即吊销其 API Token）。
- API 调用统一带请求头 `Token: <ARL_API_KEY 或用户 Token>`。

### 3.2 任务管理（资产收集）

1. 「任务管理 → 新建任务」，输入目标（域名 / IP / 网段 / URL，每行一个）。
2. 按需勾选阶段：子域爆破、端口扫描、站点识别、站点截图、证书采集、文件泄露探测、站点爬虫、POC 扫描、GitHub 泄露、WIH 等。
3. 任务状态实时显示当前阶段（域名任务 → ip 任务 → 站点任务流水线）；详情页可查看资产、敏感接口、截图、执行图。
4. 任务完成后资产进入「资产管理」，可按资产组、指纹、标签、端口多维筛选。

### 3.3 指纹库

- 「指纹规则」页新建 / YAML 导入 / 导出识别规则：`body="关键字" || title="标题" || header="响应头" || icon_hash="哈希"`。
  规则校验口径：**每段含引号总长须超过 6 个字符**（中文关键词至少 5 个字）。
- 「命中统计」页查看各指纹命中站点数；规则增删即时生效（扫描端缓存自动失效）。

### 3.4 敏感接口

- 任务内 WIH/站点数据由敏感接口引擎自动分析：21 类风险标签 + 风险分 + 置信度。
- 支持按 tag / source / 风险分 / 关键字过滤，可一键导出 CSV（Excel 兼容 BOM）。
- 「敏感规则」页可添加自定义规则（keyword + tag + location + mode + 权重）。

### 3.5 资产组与持续监控

1. 「资产管理 → 资产组」创建范围（域名或 IP 段），可作为任务的关联范围。
2. 「计划任务」按 cron 周期对范围重扫；每次运行后自动与上一轮快照比对。
3. 「变化历史」查看域名 / 端口 / 站点 / 标题 / 证书临期的新增 / 移除 / 变更明细；可接入通知渠道告警。

### 3.6 GitHub 泄露监控

- 「Sources」页配置 GitHub Token（或经集成凭证页管理）。
- 「GitHub 泄露监控」页创建关键词监控计划（cron 周期跑）或一次性任务；命中结果含仓库、文件路径与内容预览。

### 3.7 会话池（需要登录态的数据源）

1. 部署机执行 `scripts/session_login.py --source fengniao --account default --login-url https://www.riskbird.com/`，
   有头浏览器人工登录后 storage_state 加密入池。
2. 「会话池」页查看账号、探活、抓取窗口（noVNC 直连 6100-6102 端口）。

### 3.8 平台 Agent 与 MCP

- 「Agent」页对话式操作平台（创建任务、查询资产）；需在 AI 配置页填入模型凭证。
- 对外 MCP 服务端点 `/api/mcp`（JSON-RPC），提供 9 个工具，无需 AI key 即可对接外部客户端。

### 3.9 通知与集成

- 「消息通知」页配置钉钉 / 飞书 / 企微 / 邮件 / Webhook；监控变化与任务完成自动推送。
- 「企业风鸟」需先在会话池登录风鸟；测绘引擎（FOFA / Hunter / Quake）凭证在「Sources」页配置，支持连接测试。

### 3.10 运行时与运维

- 「运行状态」页查看队列、worker 心跳、调度器、任务成功率与近期错误。
- 常用运维命令：

```bash
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env ps        # 状态
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env logs -f web   # 日志
docker compose -f deploy/docker-compose.yml --env-file deploy/credentials.env up -d --build # 升级重建
```

- 数据备份：备份命名卷 `arl_mongodb_data`（mongodump 亦可）；升级前建议快照。

## 四、安全注意事项

- 首次部署后**立即修改默认管理员密码**；`credentials.env` 与 `deploy/config.yaml` 权限 600，永不入库。
- 平台仅监听 `:5003`，公网暴露请置于 VPN / 反向代理 + 认证之后。
- 所有外部引擎凭证（FOFA/Hunter/Quake/GitHub/风鸟）保存在服务端配置中，界面只回显掩码。
- 扫描会向目标发送真实请求：**只对获得授权的目标使用**。

## 五、免责声明

本工具仅用于**经授权**的安全评估与资产梳理场景。使用者在下载、安装、使用本工具前，
应确保所有行为符合当地法律法规，并已取得目标所有者的书面授权。
因使用本工具造成的任何直接或间接损失与法律责任，由使用者自行承担。
详见 [Disclaimer.md](Disclaimer.md) 与 [LICENSE](LICENSE)。

## 六、目录结构

```
├── app/                 # 后端（Flask + Celery：routes/services/tasks/utils）
├── web/                 # 前端（React + TypeScript + Vite）
├── ARL-NPoC/            # POC/漏洞验证框架（沿承 ARL-NPoC）
├── arl_tool/            # 辅助工具
├── deploy/              # 部署（compose/Dockerfile/systemd/nginx/凭据模板），见 deploy/README.md
├── scripts/             # 运维与集成工具（session_login / mcp_server / migrate_*）
├── tests/               # 测试
├── tools/               # 第三方二进制与 hostcollision 引擎源码
├── Disclaimer.md        # 免责声明
├── LICENSE              # AGPL-3.0 许可证全文
├── LICENSE.md           # 许可说明与第三方组件归因
└── version.txt          # 版本号（当前 v3.0.0）
```

## 七、致谢

- [ARL（Asset Reconnaissance Lighthouse）](https://github.com/TophantTechnology/ARL) —— 本项目的前身与基石
- httpx / naabu / puredns / dnsx / alterx / ffuf / katana / nuclei / dnsproxy 等优秀开源工具

## 八、许可证

本项目采用 **[GNU AGPL-3.0](LICENSE)** 许可证发布：

- 任何用途（个人 / 企业内部 / 商业）均可免费使用、修改、再分发；
- 修改与衍生版本必须同样以 AGPL-3.0 开源；
- 将本软件（含修改版）作为**网络服务**对外提供时，须按 AGPL 第 13 条向服务使用者提供对应源代码；
- 第三方组件（上游 ARL 等）按其原许可证归因，详见 [LICENSE.md](LICENSE.md)。

使用即表示接受 [Disclaimer.md](Disclaimer.md) 免责声明。
