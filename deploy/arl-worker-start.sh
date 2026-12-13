#!/usr/bin/env bash
# systemd 模式的 worker 启动包装：把 arl-worker@<名字> 的实例名映射到队列。
# 与 deploy/manage.sh 的 WORKERS 数组保持一致：
#   main github heavy heavy-full post post-retry collision
set -e

ROLE=worker
case "${1:-}" in
  main)        ARL_QUEUES=arltask ;;
  github)      ARL_QUEUES=arlgithub ;;
  heavy)       ARL_QUEUES=arlheavy_top ;;
  heavy-full)  ARL_QUEUES=arlheavy_full ;;
  post)        ARL_QUEUES=arlpost ;;
  post-retry)  ARL_QUEUES=arlpost_retry ;;
  collision)   ARL_QUEUES=arlcollision ;;
  *)           ARL_QUEUES="${1:-}" ;;
esac
export ROLE ARL_QUEUES

# 并发数：/etc/arl/credentials.env 里 ARL_WORKER_CONCURRENCY 可覆盖
ARL_CONCURRENCY="${ARL_WORKER_CONCURRENCY:-2}"
export ARL_CONCURRENCY

exec /opt/ARL/entrypoint.sh
