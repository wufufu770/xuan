#!/bin/bash
# 向本地开发栈的 MongoDB 写入模拟数据（数据见 scripts/dev_seed.js）。
#
# 只针对开发栈：凭据取自 deploy/dev-credentials.env，容器名默认 arl_dev_mongodb。
# 脚本只会增删带 seed: true 标记的文档，可以重复执行。
set -euo pipefail
cd "$(dirname "$0")/.."

CRED_FILE="deploy/dev-credentials.env"
CONTAINER="${ARL_DEV_MONGO:-arl_dev_mongodb}"

if [ ! -f "${CRED_FILE}" ]; then
  echo "未找到 ${CRED_FILE}，请先运行 scripts/dev_up.sh" >&2
  exit 1
fi
if [ "$(docker inspect -f '{{.State.Running}}' "${CONTAINER}" 2>/dev/null)" != "true" ]; then
  echo "容器 ${CONTAINER} 没有在运行" >&2
  exit 1
fi

APP_USER="$(grep '^MONGO_APP_USER=' "${CRED_FILE}" | cut -d= -f2)"
APP_PASSWORD="$(grep '^MONGO_APP_PASSWORD=' "${CRED_FILE}" | cut -d= -f2)"

# 容器默认是 UTC；时间字符串按本地时区生成，和界面显示保持一致
docker exec -i -e TZ="${TZ:-Asia/Shanghai}" "${CONTAINER}" mongosh --quiet \
  "mongodb://${APP_USER}:${APP_PASSWORD}@127.0.0.1:27017/arl" < scripts/dev_seed.js | tail -14
