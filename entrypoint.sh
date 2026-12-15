#!/bin/bash
# ARL 容器入口：按 ROLE 分派 web / worker / scheduler
set -e
cd /opt/ARL

ROLE="${ROLE:-web}"

# 没有挂卷时也要保证日志与会话池目录存在（gunicorn 的日志文件不会自建目录）
mkdir -p /opt/ARL/logs /opt/ARL/data/session_pool

# POC 库空库自动播种内置模板（幂等；多容器并发由 template_id 唯一索引兜底）
python -c "from app.services import poc_library; poc_library.seed_builtin_templates()" || true

case "${ROLE}" in
  web)
    # 面向容器网络 0.0.0.0（由 nginx 反代对外）；容器内不再只绑 127.0.0.1。
    # 超时默认 120s，与线上 systemd 单元保持一致（部分分析型接口冷启动可达 60–90s）。
    exec gunicorn -w "${ARL_WEB_WORKERS:-2}" -b 0.0.0.0:5013 app.main:arl_app \
      --timeout "${ARL_WEB_TIMEOUT:-120}" \
      --access-logfile /opt/ARL/logs/arl_web_access.log \
      --error-logfile /opt/ARL/logs/arl_web_error.log
    ;;
  worker)
    QUEUES="${ARL_QUEUES:-arltask,arlheavy_top,arlheavy_full,arlpost,arlpost_retry,arlcollision,arlgithub}"
    exec celery -A app.celerytask.celery worker \
      -Q "${QUEUES}" -c "${ARL_CONCURRENCY:-2}" -n "dev@arl" -O fair
    ;;
  scheduler)
    exec python -m app.scheduler
    ;;
  *)
    echo "未知 ROLE: ${ROLE}（web/worker/scheduler）" >&2
    exit 1
    ;;
esac
