from flask_restx import Resource, Namespace

from . import ARLResource
from app.utils import conn_db as conn, auth
from app.utils.site_scope import visible_site_query
from app.services.system_health import collect_health

ns = Namespace('stats', description="仪表盘统计聚合")


@ns.route('/summary/')
class StatsSummary(ARLResource):
    @auth
    def get(self):
        """仪表盘统计聚合：卡片计数 + 解析漏斗 + 指纹去重"""
        def count(collection, query=None):
            try:
                return conn(collection).count_documents(query or {})
            except Exception:
                return 0

        resolved_domains = count('domain', {"resolve_status": "resolved"})
        # 漏洞扫描已下线；保留字段以兼容旧客户端。
        vulns = 0
        visible_tasks = {"archived": {"$ne": True}}
        try:
            tasks = conn('task').count_documents(visible_tasks)
            running_tasks = conn('task').count_documents(
                {"$and": [visible_tasks, {"status": {"$nin": ["done", "error", "stop"]}}]})
        except Exception:
            tasks = running_tasks = 0
        fingerprints = 0
        try:
            rows = list(conn('site').aggregate([
                {"$unwind": "$finger"},
                {"$group": {"_id": {"$ifNull": ["$finger.name", "$finger"]}}},
                {"$count": "n"},
            ], maxTimeMS=15000))
            fingerprints = int(rows[0]["n"]) if rows else 0
        except Exception:
            fingerprints = 0
        judged_sites = count('site', {"ai_state": "judged"})
        # wih 里的 domain/all_url/url 是资源线索证据，不是敏感规则命中；
        # 卡片口径必须与线索总数分开，避免把 URL 数当敏感信息数
        wih_total = count('wih')

        data = {
            "domains": count('domain'),
            "resolved_domains": resolved_domains,
            "ips": count('ip'),
            "sites": count('site', visible_site_query({})),
            "urls": count('fileleak'),
            "certs": count('cert'),
            "wih": wih_total,
            "wih_total": wih_total,
            "wih_domain_clues": count('wih', {"record_type": "domain"}),
            "wih_all_urls": count('wih', {"record_type": "all_url"}),
            "wih_url_clues": count('wih', {"record_type": "url"}),
            "sensitive_findings": count('wih', {
                "record_type": {"$nin": ["domain", "all_url", "url"]}}),
            "cips": count('cip'),
            "services": count('service'),
            "npoc_services": count('npoc_service'),
            "vulns": vulns,
            "tasks": tasks,
            "running_tasks": running_tasks,
            "fingerprints": fingerprints,
            "judged_sites": judged_sites,
            "health": collect_health(),
        }
        return {"code": 200, "message": "success", "data": data}


@ns.route('/runtime/')
class StatsRuntime(ARLResource):
    @auth
    def get(self):
        """运行状态：组件连通性、celery worker 在线、队列积压、调度活动、近期任务健康。

        所有子项独立容错，单项失败不影响整体返回。
        """
        runtime = {}

        # Mongo：一个最便宜的查询即可判定可达
        try:
            conn('task').find_one({}, {'_id': 1})
            runtime['mongo_ok'] = True
        except Exception:
            runtime['mongo_ok'] = False

        # Broker + celery worker：连接失败=不可达；ping 单独容错（worker 未启动不影响 broker 判定）
        workers = []
        broker_ok = False
        backlog = {}
        try:
            from app.celerytask import celery
            from app.modules import CeleryRoutingKey
            queue_names = [v for k, v in vars(CeleryRoutingKey).items()
                           if not k.startswith('_') and isinstance(v, str)]
            with celery.connection() as broker_conn:
                channel = broker_conn.default_channel
                broker_ok = True
                for name in queue_names:
                    try:
                        declared = channel.queue_declare(name, passive=True)
                        backlog[name] = {
                            "messages": int(declared.message_count or 0),
                            "consumers": int(declared.consumer_count or 0),
                        }
                    except Exception:
                        # passive declare 遇到不存在的队列会关 channel，换新 channel 继续
                        backlog[name] = None
                        try:
                            channel = broker_conn.channel()
                        except Exception:
                            break
        except Exception:
            broker_ok = False
        if broker_ok:
            try:
                ping = celery.control.inspect(timeout=1.5).ping()
                if ping:
                    for name in sorted(ping):
                        workers.append({"name": name, "ok": True})
            except Exception:
                pass
        runtime['broker_ok'] = broker_ok
        runtime['workers'] = workers
        runtime['queues'] = backlog

        # 调度器活动：监控任务 + 计划任务的运行/错误计数与最近活动
        scheduler_info = {}
        try:
            scheduler_info['monitor_running'] = conn('scheduler').count_documents(
                {"status": {"$ne": "stop"}})
            scheduler_info['dispatch_errors'] = conn('scheduler').count_documents(
                {"dispatch_error": {"$nin": [None, ""]}})
            last = conn('scheduler').find_one(
                {"last_run_time": {"$gt": 0}}, sort=[('last_run_time', -1)])
            scheduler_info['last_run_date'] = (last or {}).get('last_run_date') or ""
            scheduler_info['schedule_running'] = conn('task_schedule').count_documents(
                {"status": "scheduled"})
        except Exception:
            pass
        runtime['scheduler'] = scheduler_info

        # 近期任务健康（复用 dashboard 的口径）+ 最近失败任务名单
        try:
            runtime['health'] = collect_health()
        except Exception:
            runtime['health'] = {}
        try:
            failed = []
            for item in conn('task').find(
                    {"status": "error"},
                    {"name": 1, "target": 1, "end_time": 1, "stop_reason": 1}) \
                    .sort('_id', -1).limit(5):
                failed.append({
                    "name": item.get('name'),
                    "target": item.get('target'),
                    "end_time": item.get('end_time'),
                    "reason": (item.get('stop_reason') or '')[:200],
                })
            runtime['recent_errors'] = failed
        except Exception:
            runtime['recent_errors'] = []

        return {"code": 200, "message": "success", "data": runtime}
