"""能力注册表：功能 → 依赖（容器内二进制 / 出站网络 / AI 配置）自检。

建任务页依据 /api/capabilities/ 置灰依赖缺失的开关，Agent 工具与任务引擎
共享同一份注册表，避免"点了开关、跑一半才发现工具缺失"。
自检结果缓存 10 分钟；二进制与出站状态变化低频，AI 配置改后由
routes/ai_judge.py 主动失效缓存。
"""

import os
import shutil
import socket
import time

from concurrent.futures import ThreadPoolExecutor

from app.config import Config
from app.utils import get_logger

_CACHE_TTL = 600
_cache = {"data": None, "at": 0.0}

# force 重查节流：出站探测每目标最坏 3s，防止 force 接口被高频拉起探测
_FORCE_MIN_INTERVAL = 60
_last_force = 0.0

# 出站探测目标只选 443/80 常规端口，TLS 握手成功与否不影响判定
_EGRESS_TIMEOUT = 3.0


def _bin_ok(path):
    if not path:
        return False
    path = str(path)
    if path.startswith("PATH:"):
        # PATH:nmap —— 二进制无固定路径配置，按 PATH 查找
        return bool(shutil.which(path[5:]))
    return os.path.isfile(path)


def _egress_ok(target):
    host, _, port = target.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=_EGRESS_TIMEOUT):
            return True
    except OSError:
        return False


def _ai_ok():
    try:
        from app.services.ai_judge import ai_enabled

        return bool(ai_enabled())
    except Exception as exc:
        # 不静默：检查逻辑自身的错误（如函数改名未同步）要可见
        get_logger().warning("ai capability check failed: {}".format(exc))
        return False


def _poc_library_ok():
    try:
        from app.services import poc_library

        check = poc_library.check_binary()
        return bool(check.get("available")) and bool(poc_library.enabled_templates())
    except Exception as exc:
        # 库模块不存在/未初始化时按缺失处理，但原因要可查
        get_logger().warning("poc_library capability check failed: {}".format(exc))
        return False


def _resolve_bin(name):
    if name.startswith("PATH:"):
        return name  # _bin_ok 自行按 PATH 查找
    return str(getattr(Config, name, "") or "")


# 缺失提示用友好名（Config 属性名对用户无意义）
_BIN_LABELS = {
    "PUREDNS_BIN": "puredns",
    "MASSDNS_BIN": "massdns",
    "DNSX_BIN": "dnsx",
    "ALTERX_BIN": "alterx",
    "SUBFINDER_BIN": "subfinder",
    "HTTPX_BIN": "httpx",
    "NAABU_BIN": "naabu",
    "KATANA_BIN": "katana",
    "KATANA_CHROME_PATH": "chrome",
    "FFUF_BIN": "ffuf",
    "PATH:nmap": "nmap",
    "PATH:wih": "wih",
}


def _check_bins(names):
    missing = []
    for name in names:
        if not _bin_ok(_resolve_bin(name)):
            missing.append("bins:{}".format(_BIN_LABELS.get(name, name)))
    return missing


def _check_egress(targets):
    # 任一目标可达即视为可用（上游站点单个不可达属常态）
    if not targets:
        return []
    for target in targets:
        if _egress_ok(target):
            return []
    return ["egress:{}".format("/".join(targets))]


# 功能注册表：id 与建任务 options 键一致；deps 缺失即置灰
CAPABILITIES = [
    {"id": "domain_brute", "label": "域名爆破",
     "deps": {"bins": ["PUREDNS_BIN", "MASSDNS_BIN", "DNSX_BIN"]}},
    {"id": "alt_dns", "label": "DNS 字典智能生成",
     "deps": {"bins": ["ALTERX_BIN"]}},
    {"id": "arl_search", "label": "ARL 历史查询",
     "deps": {"bins": ["SUBFINDER_BIN"],
              "egress": ["crt.sh:443", "web.archive.org:443", "api.certspotter.com:443"]}},
    {"id": "dns_query_plugin", "label": "被动收集",
     "deps": {"bins": ["SUBFINDER_BIN"],
              "egress": ["crt.sh:443", "web.archive.org:443", "api.certspotter.com:443"]}},
    {"id": "findvhost", "label": "Host 碰撞", "deps": {}},
    {"id": "port_scan", "label": "端口扫描",
     "deps": {"bins_any": [["NAABU_BIN"], ["PATH:nmap"]]}},
    {"id": "ssl_cert", "label": "SSL 证书获取", "deps": {}},
    {"id": "skip_scan_cdn_ip", "label": "跳过 CDN IP", "deps": {}},
    {"id": "site_identify", "label": "站点发现与识别", "deps": {}},
    {"id": "site_capture", "label": "站点截图",
     "deps": {"bins": ["KATANA_CHROME_PATH"]}},
    {"id": "site_spider", "label": "站点爬虫", "deps": {}},
    {"id": "search_engines", "label": "搜索引擎调用",
     "deps": {"egress": ["www.baidu.com:443", "cn.bing.com:443"]}},
    {"id": "web_info_hunter", "label": "WIH 调用",
     "deps": {"bins": ["PATH:wih"]}},
    {"id": "file_leak", "label": "目录扫描",
     "deps": {"bins": ["FFUF_BIN"]}},
    {"id": "wayback_backtrack", "label": "Wayback 历史回溯",
     "deps": {"egress": ["web.archive.org:443"]}},
    {"id": "bing_deep", "label": "Bing 深度搜索",
     "deps": {"bins": ["KATANA_CHROME_PATH"], "egress": ["cn.bing.com:443"]}},
    {"id": "js_deep", "label": "JS 深度分析",
     "deps": {"bins": ["KATANA_BIN", "KATANA_CHROME_PATH"]}},
    {"id": "framework_probe", "label": "框架驱动探测", "deps": {}},
    {"id": "ai_judge", "label": "AI 资产研判", "deps": {"ai": True}},
    {"id": "shadow_asset", "label": "影子资产识别", "deps": {}},
    {"id": "bface_discover", "label": "B 面发现", "deps": {}},
    {"id": "npoc_service_detection", "label": "服务协议识别", "deps": {}},
    {"id": "poc_scan", "label": "POC 扫描", "deps": {"custom": "poc_library"}},
]

# 后端已注册但尚无前端入口的功能（可见即可决策：补 UI 或确认废弃）。
# 名单以前端 API 调用面核实过，宁缺毋滥。
UNEXPOSED_BACKENDS = [
    {"id": "entry", "area": "assets", "note": "入口资产清单（/api/entry/），任务发现的候选入口无查看页"},
    {"id": "host_collision", "area": "assets", "note": "Host 碰撞候选管理（/api/host_collision/），建任务有开关但结果无处可看"},
    {"id": "github_task", "area": "monitoring",
     "note": "GitHub 关键字监控三件套（task/scheduler/monitor_result，/api/github*/），需 GITHUB_TOKEN，无页面无配置入口"},
    {"id": "task_fofa", "area": "tasks", "note": "FOFA 任务下发（/api/task_fofa/submit、/test），无查询页面"},
    {"id": "appdl", "area": "enterprise", "note": "APP 下载链接聚合（/api/appdl/），旧控制台 301 后无对应页"},
    {"id": "plugin_update", "area": "system", "note": "插件更新检查（/api/plugin_update/），无页面"},
]


def _evaluate_cap(cap):
    """单个能力的依赖检查（bins 本地毫秒级；egress 最坏 3s）。"""
    missing = []
    deps = cap.get("deps", {})
    missing.extend(_check_bins(deps.get("bins", [])))
    for group in deps.get("bins_any", []):
        if not any(_bin_ok(_resolve_bin(n)) for n in group):
            missing.append("any:{}".format("+".join(group)))
    missing.extend(_check_egress(deps.get("egress", [])))
    if deps.get("ai") and not _ai_ok():
        missing.append("ai:未配置可用的大模型供应商")
    if deps.get("custom") == "poc_library" and not _poc_library_ok():
        missing.append("poc_library:模板库为空")
    return {
        "id": cap["id"],
        "label": cap["label"],
        "ok": not missing,
        "missing": missing,
    }


def get_capabilities(force=False):
    """返回全部功能能力及缺失项；缓存 10 分钟。

    force=True 强制重查，但有 60s 节流：出站探测最坏每目标 3s，
    不节流时任何登录用户都能用 force 反复打满 socket。节流窗口内的
    force 退化为普通读（缓存 10 分钟内直接回缓存）。节流按 worker
    进程各自记账，N 个 worker 窗口内最多 N 次真实重查。
    各能力并行检查，全量重查耗时从串行最坏 ~20s 降到最慢单项 ~3s。
    """
    global _last_force
    now = time.time()
    force_throttled = False
    if force and _cache["data"] and now - _last_force < _FORCE_MIN_INTERVAL:
        # 节流窗口内的 force 退化为普通读（下面命中缓存即返回）
        force = False
        force_throttled = True
    if not force and _cache["data"] and now - _cache["at"] < _CACHE_TTL:
        if force_throttled:
            return dict(_cache["data"], force_throttled=True)
        return _cache["data"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_evaluate_cap, CAPABILITIES))
    data = {
        "capabilities": results,
        "unexposed_backends": UNEXPOSED_BACKENDS,
        "checked_at": int(now),
        "force_throttled": False,
    }
    _cache["data"] = data
    _cache["at"] = now
    if force:
        _last_force = now
    return data


def invalidate_cache():
    _cache["data"] = None


def capability_ok(cap_id):
    for item in get_capabilities().get("capabilities", []):
        if item["id"] == cap_id:
            return item["ok"]
    # 未登记的能力默认可用，避免误伤
    return True


def log_capabilities_summary():
    """启动时自检输出，日志可 grep 'capabilities self-check'。
    必须用 arlv2 logger——current_app.logger 无 handler，INFO 会被 logging
    lastResort 静默丢弃（修复前自检日志从未真正输出过）。"""
    data = get_capabilities()
    bad = [c for c in data["capabilities"] if not c["ok"]]
    logger = get_logger()
    logger.info(
        "capabilities self-check: %d/%d ok%s",
        len(data["capabilities"]) - len(bad),
        len(data["capabilities"]),
        ("; missing: " + ",".join(
            "{}({})".format(c["id"], "|".join(c["missing"])) for c in bad)) if bad else "",
    )
