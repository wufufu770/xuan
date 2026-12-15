import bson
import re
from app import utils
from app.config import Config
from app.modules import TaskStatus, TaskTag, TaskType, CeleryAction

logger = utils.get_logger()


BOOLEAN_OPTION_FIELDS = [
    "domain_brute",
    "alt_dns",
    "arl_search",
    "dns_query_plugin",
    "port_scan",
    "service_detection",
    "service_brute",
    "os_detection",
    "site_identify",
    "site_capture",
    "file_leak",
    "search_engines",
    "site_spider",
    "ssl_cert",
    "skip_scan_cdn_ip",
    "nuclei_scan",
    "nuclei_scan_confirm",
    "findvhost",
    "web_info_hunter",
    "npoc_service_detection",
    "wayback_backtrack",
    "bface_discover",
    "bing_deep",
    "js_deep",
    "framework_probe",
    "shadow_asset",
    "ai_judge",
    "poc_scan",
]


def _strict_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def normalize_task_options(options):
    options = dict(options or {})
    for key in BOOLEAN_OPTION_FIELDS:
        options[key] = _strict_bool(options.get(key, False))

    # 漏洞扫描能力已下线。旧任务/策略可继续读取，但恢复执行时不再启用这些选项。
    options["nuclei_scan"] = False
    options["nuclei_scan_confirm"] = False
    options["service_brute"] = False
    options["poc_config"] = []
    options["brute_config"] = []

    if not Config.ENABLE_NMAP_SERVICE_DETECTION:
        options["service_detection"] = False
    if not Config.ENABLE_NMAP_OS_DETECTION:
        options["os_detection"] = False

    return _capability_gate(options)


def _capability_gate(options):
    """依赖缺失的能力强制关闭。

    策略模式/自定义开关/API 直调/Agent submit_task/任务恢复全走
    normalize_task_options，在这里门控即全覆盖。单项检查有 10 分钟缓存，
    正常开销可忽略；被关闭的选项记 warning 日志可查。
    """
    from app import capabilities

    gated = []
    for key in BOOLEAN_OPTION_FIELDS:
        if options.get(key) and not capabilities.capability_ok(key):
            options[key] = False
            gated.append(key)
    if gated:
        logger.warning(
            "capability gate disabled options {} (deps missing)".format(gated))
    return options


def target2list(target):
    target = target.strip().lower()
    target_lists = re.split(r",|\s", target)
    # 清除空白符
    target_lists = list(filter(None, target_lists))
    target_lists = list(set(target_lists))

    return target_lists


def get_ip_domain_list(target):
    target_lists = target2list(target)
    ip_list = set()
    domain_list = set()
    for item in target_lists:
        if not item:
            continue

        if utils.is_vaild_ip_target(item):
            if not utils.not_in_black_ips(item):
                raise Exception("{} 在黑名单IP中".format(item))
            ip_list.add(item)

        elif utils.domain.is_forbidden_domain(item):
            raise Exception("{} 包含在禁止域名内".format(item))

        elif utils.is_valid_domain(item):
            if utils.check_domain_black(item):
                raise Exception("{} 包含在系统黑名单中".format(item))

            domain_list.add(item)

        elif utils.is_valid_fuzz_domain(item):
            domain_list.add(item)
        else:
            raise Exception("{} 无效的目标".format(item))

    return ip_list, domain_list


def build_task_data(task_name, task_target, task_type, task_tag, options):

    # 检查是不是IP ,域名任务等
    avail_task_type = [TaskType.IP, TaskType.DOMAIN]
    if task_type not in avail_task_type:
        raise Exception("漏洞扫描任务已下线，仅支持资产测绘任务")

    avail_task_tag = [TaskTag.MONITOR, TaskTag.TASK]
    if task_tag not in avail_task_tag:
        raise Exception("{} 无效的 task_tag".format(task_type))

    if not isinstance(options, dict):
        raise Exception("{} 不是 dict".format(options))

    options_cp = normalize_task_options(options)

    # 针对IP 任务关闭下面的选项
    if task_type == TaskType.IP:
        disable_options = {
            "domain_brute": False,
            "alt_dns": False,
            "dns_query_plugin": False,
            "arl_search": False
        }
        options_cp.update(disable_options)

    task_data = {
        'name': task_name,
        'target': task_target,
        'start_time': '-',
        'status': TaskStatus.WAITING,
        'type': task_type,
        "task_tag": task_tag,
        'options': options_cp,
        "end_time": "-",
        "service": [],
        "celery_id": "",
    }
    if task_type == TaskType.DOMAIN:
        task_data.update({
            "heavy_top_celery_id": "",
            "heavy_full_celery_id": "",
            "post_celery_id": "",
            "post_retry_celery_id": "",
            "collision_celery_id": "",
            "workflow_phase": "light_queued",
        })

    return task_data


def submit_task(task_data):
    from app import celerytask

    target = task_data["target"]
    utils.conn_db('task').insert_one(task_data)
    task_id = str(task_data.pop("_id"))
    task_data["task_id"] = task_id

    celery_action = ""
    type_map_action = {
        TaskType.DOMAIN: CeleryAction.DOMAIN_TASK,
        TaskType.IP: CeleryAction.IP_TASK,
        TaskType.ASSET_SITE_UPDATE: CeleryAction.ASSET_SITE_UPDATE,
        TaskType.FOFA: CeleryAction.FOFA_TASK,
        TaskType.ASSET_SITE_ADD: CeleryAction.ADD_ASSET_SITE_TASK,
        TaskType.ASSET_WIH_UPDATE: CeleryAction.ASSET_WIH_UPDATE,
    }

    task_type = task_data["type"]
    if task_type in type_map_action:
        celery_action = type_map_action[task_type]

    assert celery_action

    task_options = {
        "celery_action": celery_action,
        "data": task_data
    }

    try:
        celery_id = celerytask.arl_task.delay(options=task_options)
        logger.info("target:{} task_id:{} celery_id:{}".format(target, task_id, celery_id))

        values = {"$set": {"celery_id": str(celery_id)}}
        task_data["celery_id"] = str(celery_id)
        utils.conn_db('task').update_one({"_id": bson.ObjectId(task_id)}, values)

    except Exception as e:
        utils.conn_db('task').delete_one({"_id": bson.ObjectId(task_id), "status": TaskStatus.WAITING})
        logger.info("下发失败 {}".format(target))
        raise e

    return task_data


# 直接根据目标下发任务
def submit_task_task(target, name, options):
    task_data_list = []

    ip_list, domain_list = get_ip_domain_list(target)

    if ip_list:
        ip_target = " ".join(ip_list)
        task_data = build_task_data(task_name=name, task_target=ip_target,
                                    task_type=TaskType.IP, task_tag=TaskTag.TASK,
                                    options=options)

        task_data = submit_task(task_data)
        task_data_list.append(task_data)

    if domain_list:
        for domain_target in domain_list:
            task_data = build_task_data(task_name=name, task_target=domain_target,
                                        task_type=TaskType.DOMAIN, task_tag=TaskTag.TASK,
                                        options=options)
            task_data = submit_task(task_data)
            task_data_list.append(task_data)

    return task_data_list


def submit_add_asset_site_task(task_name: str, target: list, options: dict) -> dict:
    task_data = {
        'name': task_name,
        'target': "站点：{}".format(len(target)),
        'start_time': '-',
        'status': TaskStatus.WAITING,
        'type': TaskType.ASSET_SITE_ADD,
        "task_tag": TaskTag.TASK,
        'options': options,
        "end_time": "-",
        "service": [],
        "cruising_target": target,
        "celery_id": ""
    }
    task_data = submit_task(task_data)
    return task_data


def get_task_data(task_id):
    task_data = utils.conn_db('task').find_one({'_id': bson.ObjectId(task_id)})
    return task_data


def restart_task(task_id):
    name_pre = "重新运行-"
    task_data = get_task_data(task_id)
    if not task_data:
        raise Exception("没有找到 task_id : {}".format(task_id))

    # 把一些基础字段初始化
    task_data.pop("_id")
    task_data["start_time"] = "-"
    task_data["status"] = TaskStatus.WAITING
    task_data["end_time"] = "-"
    task_data["service"] = []
    task_data["celery_id"] = ""
    reset_fields = [
        "statistic",
        "stop_reason",
        "stop_source",
        "stop_celery_id",
        "stopped_celery_ids",
        "active_celery_matches",
        "sync_status",
        "locked_at",
        "updated_at",
        "heavy_top_celery_id",
        "heavy_full_celery_id",
        "post_celery_id",
        "post_retry_celery_id",
        "collision_celery_id",
        "active_celery_id",
        "active_celery_action",
        "active_celery_updated_at",
        "post_attempt",
        "workflow_error",
        "workflow_warning",
        "workflow_phase",
        "workflow_celery_id",
    ]
    for field in reset_fields:
        if field in task_data:
            task_data.pop(field)
    name = task_data["name"]
    if name_pre not in name:
        task_data["name"] = name_pre + name

    task_type = task_data["type"]
    task_tag = task_data.get("task_tag", "")
    if task_type == TaskType.DOMAIN:
        task_data["workflow_phase"] = "light_queued"

    # 特殊情况单独判断
    if task_type == TaskType.RISK_CRUISING and task_tag == TaskTag.RISK_CRUISING:
        if task_data.get("result_set_id"):
            raise Exception("task_id : {}, 不支持该任务重新运行".format(task_id))

    # 监控任务的重新下发有点麻烦
    if task_type == TaskType.DOMAIN and task_tag == TaskTag.MONITOR:
        raise Exception("task_id : {}, 不支持该任务重新运行".format(task_id))

    elif task_type == TaskType.IP and task_data["options"].get("scope_id"):
        raise Exception("task_id : {}, 不支持该任务重新运行".format(task_id))

    submit_task(task_data)

    return task_data
