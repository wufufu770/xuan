#!/usr/bin/env bash
# 玄览 systemd 模式安装/升级脚本。
#
# 用法：sudo ./install.sh [--skip-build]
#   --skip-build  跳过前端构建（web/dist 已存在时升级后端用）
#
# 部署形态：
#   - 代码目录：/opt/ARL（本仓库内容，不含 .git / node_modules / data）
#   - Python：/opt/ARL/venv
#   - 前端产物：/opt/ARL/web/dist（宿主 nginx 托管）
#   - 凭据：/etc/arl/credentials.env（600）
#   - MongoDB / RabbitMQ：deploy/docker-compose.infrastructure.yml（arl-infra.service）
#   - 应用：arl-web / arl-scheduler / arl-worker@{main,github,heavy,heavy-full,post,post-retry,collision}
set -Eeuo pipefail

SKIP_BUILD=0
[ "${1:-}" = "--skip-build" ] && SKIP_BUILD=1

test "$(id -u)" -eq 0 || { echo "请使用 sudo 运行" >&2; exit 1; }

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET=/opt/ARL
CRED_SRC="${REPO_DIR}/deploy/credentials.env.example"
CRED_DST=/etc/arl/credentials.env

echo "==> 同步代码到 ${TARGET}"
mkdir -p "${TARGET}"
rsync -a --delete \
  --exclude '.git' --exclude 'web/node_modules' --exclude 'web/dist' \
  --exclude 'data' --exclude 'logs' --exclude '*.pyc' \
  "${REPO_DIR}/" "${TARGET}/"

echo "==> Python 虚拟环境与依赖"
python3 -m venv "${TARGET}/venv"
"${TARGET}/venv/bin/pip" install --no-cache-dir -r "${TARGET}/requirements.lock.txt"
"${TARGET}/venv/bin/pip" install --no-cache-dir --no-deps -e "${TARGET}/ARL-NPoC"

echo "==> 扫描器二进制"
if [ -d "${TARGET}/bin" ]; then
  find "${TARGET}/bin" -maxdepth 1 -type f ! -name '.*' -exec install -m 0755 {} /usr/local/bin/ \;
fi

echo "==> 应用配置"
if [ ! -f "${TARGET}/app/config.yaml" ]; then
  cp "${TARGET}/app/config.yaml.template" "${TARGET}/app/config.yaml"
  echo "    已从模板生成 ${TARGET}/app/config.yaml，请填入真实 key 后重启服务"
fi
mkdir -p "${TARGET}/logs" "${TARGET}/data/session_pool" "${TARGET}/data/poc_library"

if [ "${SKIP_BUILD}" -eq 0 ]; then
  echo "==> 构建前端（npm ci + vite build）"
  command -v node >/dev/null || { echo "需要 Node.js（>=20）构建前端" >&2; exit 1; }
  (cd "${TARGET}/web" && npm config set registry https://registry.npmmirror.com && npm ci && npm run build)
else
  echo "==> 跳过前端构建"
  [ -f "${TARGET}/web/dist/index.html" ] || { echo "web/dist 不存在，去掉 --skip-build 重跑" >&2; exit 1; }
fi

echo "==> 凭据文件"
mkdir -p /etc/arl
if [ ! -f "${CRED_DST}" ]; then
  cp "${CRED_SRC}" "${CRED_DST}"
  chmod 600 "${CRED_DST}"
  echo "    已生成 ${CRED_DST}，请填入真实值后执行 systemctl start arl-infra"
fi

echo "==> Chrome for Testing（可选，失败不阻塞）"
bash "${TARGET}/deploy/fetch_chrome.sh" || echo "    Chrome 下载失败：截图/动态渲染运行时会报错"

echo "==> systemd 单元"
install -m 0644 "${TARGET}/deploy/systemd/arl-infra.service" /etc/systemd/system/
install -m 0644 "${TARGET}/deploy/systemd/arl-web.service" /etc/systemd/system/
install -m 0644 "${TARGET}/deploy/systemd/arl-scheduler.service" /etc/systemd/system/
install -m 0644 "${TARGET}/deploy/systemd/arl-worker@.service" /etc/systemd/system/
# arl-worker-start.sh 就在仓库内，补执行位即可
chmod 0755 "${TARGET}/deploy/arl-worker-start.sh"

echo "==> 宿主 nginx 站点"
if [ -d /etc/nginx/conf.d ] && [ -d /etc/nginx ] && command -v nginx >/dev/null; then
  install -m 0644 "${TARGET}/deploy/nginx-systemd.conf" /etc/nginx/conf.d/arl.conf
  nginx -t && systemctl reload nginx || echo "    nginx 配置检查未通过，请手工核对 /etc/nginx/conf.d/arl.conf"
else
  echo "    未检测到宿主 nginx，跳过（可手工安装 deploy/nginx-systemd.conf）"
fi

systemctl daemon-reload

echo "==> 完成。启动方式："
echo "    sudo /opt/ARL/deploy/manage.sh start"
echo "首次部署请先填写 ${CRED_DST} 与 ${TARGET}/app/config.yaml。"
