"""人工指纹规则应用：让 fingerprint 集合的规则真正参与站点识别。

历史缺陷：人工规则只有 CRUD（新增/导入/导出/删除），检测端没有任何
读取方——observer_ward 二进制默认缺失且开关关闭，规则库"只写不读"，
指纹页的规则页签形同虚设。本模块在站点信息定稿阶段补上应用环节：

- title=      匹配站点标题（不区分大小写包含）
- header=     匹配响应头文本（不区分大小写包含）
- icon_hash=  匹配 favicon mmh3 哈希（整数相等）
- body=       站点数据不保留响应体，仅当存在 body 规则时按需轻量抓取

命中即把规则名追加进 site.finger（categories=human_rule），后续
gen_stat_finger_map 会自动汇入指纹统计，无需改统计链路。
"""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app import utils
from app.utils import get_logger, http_req

logger = get_logger()

RULES_CACHE_TTL = 30
BODY_FETCH_TIMEOUT = (3.1, 8)
BODY_FETCH_MAX_SITES = 200
BODY_FETCH_MAX_BYTES = 262144
BODY_FETCH_WORKERS = 8
HUMAN_FINGER_CATEGORY = "human_rule"

_RULES_CACHE = {"loaded_at": 0.0, "rules": []}
_RULES_CACHE_LOCK = threading.Lock()


def load_human_rules(force=False):
    """读取并解析人工规则，30s 进程内缓存。返回 [{id, name, rule_map}]。"""
    now = time.time()
    with _RULES_CACHE_LOCK:
        if not force and now - _RULES_CACHE["loaded_at"] < RULES_CACHE_TTL:
            return _RULES_CACHE["rules"]

    rules = []
    for item in utils.conn_db("fingerprint").find({}, {"name": 1, "human_rule": 1}):
        rule_map = utils.parse_human_rule(str(item.get("human_rule") or ""))
        if not rule_map:
            continue
        rules.append({
            "id": str(item.get("_id") or ""),
            "name": str(item.get("name") or "").strip() or str(item.get("_id") or ""),
            "rule_map": rule_map,
        })

    with _RULES_CACHE_LOCK:
        _RULES_CACHE["loaded_at"] = time.time()
        _RULES_CACHE["rules"] = rules
    return rules


def invalidate_human_rules_cache():
    """规则增删改后调用，下一批立即读到新规则。"""
    with _RULES_CACHE_LOCK:
        _RULES_CACHE["loaded_at"] = 0.0


def _finger_names(site_info):
    names = set()
    for finger in site_info.get("finger") or []:
        name = str((finger or {}).get("name") or "").strip().lower()
        if name:
            names.add(name)
    return names


def _append_human_finger(site_info, name):
    if name.lower() in _finger_names(site_info):
        return False
    site_info.setdefault("finger", []).append({
        "icon": "default.png",
        "name": name,
        "confidence": "90",
        "version": "",
        "website": "",
        "categories": [HUMAN_FINGER_CATEGORY],
    })
    return True


def _rule_matches(rule_map, site_info, body):
    for value in rule_map.get("title") or []:
        if str(value).lower() in str(site_info.get("title") or "").lower():
            return True
    for value in rule_map.get("headers") or []:
        if str(value).lower() in str(site_info.get("headers") or "").lower():
            return True
    favicon_hash = (site_info.get("favicon") or {}).get("hash")
    if rule_map.get("favicon_hash") and favicon_hash is not None:
        try:
            if int(favicon_hash) in rule_map["favicon_hash"]:
                return True
        except (TypeError, ValueError):
            pass
    for value in rule_map.get("html") or []:
        if str(value).lower() in body.lower():
            return True
    return False


def _fetch_body(site):
    """轻量抓响应体供 body= 规则匹配；截断到上限，失败静默为空。"""
    try:
        conn = http_req(site, timeout=BODY_FETCH_TIMEOUT,
                        max_body_bytes=BODY_FETCH_MAX_BYTES)
        if conn.status_code != 200:
            return ""
        return conn.text or ""
    except Exception:
        return ""


def apply_human_fingerprints(site_info_list):
    """把人工规则打到站点 finger 上。返回 meta 计数，空规则库时零开销。"""
    site_info_list = [item for item in site_info_list or [] if isinstance(item, dict)]
    if not site_info_list:
        return {"rule_count": 0, "matched_site_count": 0, "matched_finger_count": 0}

    rules = load_human_rules()
    meta = {
        "rule_count": len(rules),
        "matched_site_count": 0,
        "matched_finger_count": 0,
    }
    if not rules:
        return meta

    bodies = {}
    if any(rule["rule_map"].get("html") for rule in rules):
        need_sites = [
            str(item.get("site") or "").strip()
            for item in site_info_list[:BODY_FETCH_MAX_SITES]
        ]
        need_sites = [site for site in need_sites if site]
        if need_sites:
            with ThreadPoolExecutor(max_workers=BODY_FETCH_WORKERS) as pool:
                for site, body in zip(need_sites, pool.map(_fetch_body, need_sites)):
                    bodies[site] = body

    for item in site_info_list:
        site = str(item.get("site") or "").strip()
        body = bodies.get(site, "")
        site_matched = False
        for rule in rules:
            if _rule_matches(rule["rule_map"], item, body):
                if _append_human_finger(item, rule["name"]):
                    meta["matched_finger_count"] += 1
                site_matched = True
        if site_matched:
            meta["matched_site_count"] += 1

    if meta["matched_finger_count"]:
        logger.info("human fingerprint merged sites:{} fingers:{} rules:{}".format(
            meta["matched_site_count"], meta["matched_finger_count"], meta["rule_count"]))
    return meta
