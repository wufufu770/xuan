"""nuclei 模板 POC 库（新 POC 体系的核心服务）。

双层结构：
- 磁盘：POC_LIBRARY_DIR 下 <template_id>.yaml，nuclei 扫描时直接 -t 引用；
- Mongo：nuclei_template 索引集合（id/名称/严重度/标签/启用状态），供列表筛选
  与任务取模板，不存 YAML 本体。

命中结果写 poc_result 集合（task 维度），供任务详情与 PoC 页展示。
旧 NPoC POC 库已下线（commit 15e7268），本模块是其替代品。
"""

import hashlib
import json
import os
import re
import subprocess

import yaml
from bson.objectid import ObjectId
from pymongo.errors import BulkWriteError, DuplicateKeyError

from app import utils
from app.config import Config

logger = utils.get_logger()

TEMPLATE_COLLECTION = "nuclei_template"
HIT_COLLECTION = "poc_result"

ALLOWED_SEVERITIES = ("critical", "high", "medium", "low", "info")
# nuclei 模板 id 实际字符集较宽，落盘文件名只保留安全字符
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.-]+")
# 模板必须有 id 与 info.name 才能进库
_YAML_MAX_BYTES = 2 * 1024 * 1024


def _ensure_dir():
    os.makedirs(Config.POC_LIBRARY_DIR, exist_ok=True)
    return Config.POC_LIBRARY_DIR


def template_path(template_id):
    return os.path.join(_ensure_dir(), _SAFE_ID.sub("_", str(template_id)) + ".yaml")


def parse_template(content, filename=None):
    """YAML 文本 -> 索引字段 dict；不合法抛 ValueError（消息面向用户）。"""
    if not content or not content.strip():
        raise ValueError("模板内容为空")
    if len(content.encode("utf-8")) > _YAML_MAX_BYTES:
        raise ValueError("模板超过 2MB，请拆分后再导入")
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ValueError("YAML 解析失败：{}".format(str(exc)[:200]))
    if not isinstance(data, dict):
        raise ValueError("模板必须是 YAML 映射（包含 id 与 info.name）")

    template_id = str(data.get("id") or "").strip()
    info = data.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    name = str(info.get("name") or "").strip()
    if not template_id:
        raise ValueError("模板缺少 id 字段")
    if not name:
        raise ValueError("模板缺少 info.name 字段")

    severity = str(info.get("severity") or "info").strip().lower()
    if severity not in ALLOWED_SEVERITIES:
        raise ValueError("severity 必须是 {} 之一".format("/".join(ALLOWED_SEVERITIES)))

    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    elif isinstance(tags, list):
        tags = [str(t).strip() for t in tags if str(t).strip()]
    else:
        tags = []

    classification = info.get("classification") or {}
    if isinstance(classification, dict):
        cve_ids = classification.get("cve-id") or []
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]
    else:
        cve_ids = []

    return {
        "template_id": template_id,
        "name": name,
        "severity": severity,
        "tags": tags[:20],
        "description": str(info.get("description") or "").strip()[:500],
        "cve_ids": [str(c) for c in cve_ids][:10],
        "filename": filename or (template_id + ".yaml"),
    }


def import_template(content, filename=None, source="manual"):
    """导入单个模板：校验 -> 落盘 -> 更新索引。返回索引文档的 _id 与 template_id。"""
    fields = parse_template(content, filename=filename)
    path = template_path(fields["template_id"])
    _ensure_dir()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content if content.endswith("\n") else content + "\n")

    shasum = hashlib.sha256(content.encode("utf-8")).hexdigest()
    conn = utils.conn_db(TEMPLATE_COLLECTION)
    doc = conn.find_one({"template_id": fields["template_id"]})
    update = {
        "template_id": fields["template_id"],
        "name": fields["name"],
        "severity": fields["severity"],
        "severity_order": ALLOWED_SEVERITIES.index(fields["severity"]),
        "tags": fields["tags"],
        "description": fields["description"],
        "cve_ids": fields["cve_ids"],
        "path": path,
        "shasum": shasum,
        "source": source,
        "update_date": utils.curr_date(),
    }
    if doc:
        conn.update_one({"_id": doc["_id"]}, {"$set": update})
        return str(doc["_id"]), fields["template_id"], False
    update.update({
        "enabled": True,
        "create_date": utils.curr_date(),
    })
    try:
        return str(conn.insert_one(update).inserted_id), fields["template_id"], True
    except DuplicateKeyError:
        # 并发导入同 id：唯一索引兜底，转为覆盖更新
        winner = conn.find_one({"template_id": fields["template_id"]})
        if winner:
            conn.update_one({"_id": winner["_id"]}, {"$set": update})
            return str(winner["_id"]), fields["template_id"], False
        raise


def import_dir(path, source="import_dir"):
    """批量导入目录下所有 .yaml/.yml 模板。返回 {imported, updated, failed} 计数。"""
    imported, updated, failed = 0, 0, 0
    if not os.path.isdir(path):
        raise ValueError("目录不存在：{}".format(path))
    for root, _dirs, files in os.walk(path):
        for filename in sorted(files):
            if not filename.lower().endswith((".yaml", ".yml")):
                continue
            full = os.path.join(root, filename)
            try:
                with open(full, "r", encoding="utf-8") as handle:
                    content = handle.read()
                _, _tid, created = import_template(content, filename=filename, source=source)
                if created:
                    imported += 1
                else:
                    updated += 1
            except Exception as exc:
                failed += 1
                logger.warning("poc import_dir {} failed: {}".format(full, exc))
    return {"imported": imported, "updated": updated, "failed": failed}


def delete_templates(ids):
    """按索引 _id 批量删除：连带删除磁盘文件。返回删除数。"""
    conn = utils.conn_db(TEMPLATE_COLLECTION)
    deleted = 0
    for raw_id in ids:
        try:
            oid = ObjectId(str(raw_id))
        except Exception:
            continue
        doc = conn.find_one({"_id": oid})
        if not doc:
            continue
        path = doc.get("path")
        if path and os.path.isfile(path) and path.startswith(_ensure_dir()):
            try:
                os.unlink(path)
            except OSError as exc:
                logger.warning("poc delete file {} failed: {}".format(path, exc))
        conn.delete_one({"_id": oid})
        deleted += 1
    return deleted


def set_enabled(template_oid, enabled):
    conn = utils.conn_db(TEMPLATE_COLLECTION)
    result = conn.update_one(
        {"_id": ObjectId(str(template_oid))},
        {"$set": {"enabled": bool(enabled), "update_date": utils.curr_date()}})
    return result.matched_count > 0


def enabled_templates():
    """任务扫描用：所有启用模板的磁盘路径（按严重度排序，高危先跑）。"""
    conn = utils.conn_db(TEMPLATE_COLLECTION)
    order = {sev: idx for idx, sev in enumerate(ALLOWED_SEVERITIES)}
    docs = conn.find({"enabled": True}, {"path": 1, "severity": 1})
    valid = [d for d in docs if d.get("path") and os.path.isfile(d["path"])]
    valid.sort(key=lambda d: order.get(d.get("severity"), 99))
    return [d["path"] for d in valid]


def seed_builtin_templates():
    """空库时导入随镜像分发的内置模板（幂等，可重复调用）。

    并发播种（多容器同时启动）由 template_id 唯一索引兜底：
    import_dir 逐文件捕获异常，重复项计入 failed，不影响其余导入。
    """
    builtin_dir = Config.POC_BUILTIN_DIR
    if not os.path.isdir(builtin_dir):
        return {"skipped": True, "reason": "builtin dir missing: {}".format(builtin_dir)}
    conn = utils.conn_db(TEMPLATE_COLLECTION)
    # 先建唯一索引再导入：多容器 entrypoint 并发播种时，重复项由
    # DuplicateKeyError 兜底（import_template 转覆盖更新），不会出现重复行
    conn.create_index([("template_id", 1)], unique=True,
                      name="template_id_1_unique")
    if conn.count_documents({}) > 0:
        return {"skipped": True, "reason": "library not empty"}
    result = import_dir(builtin_dir, source="builtin")
    if result["imported"]:
        logger.info("poc builtin templates seeded: {}".format(result))
    return dict(result, skipped=False)


def check_binary():
    """nuclei 可用性：{"available": bool, "version": str}。"""
    try:
        pro = subprocess.run(["nuclei", "-version"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if pro.returncode == 0:
            # nuclei 的版本横幅打到 stderr
            version = ((pro.stdout or b"") + (pro.stderr or b"")).decode("utf-8", "ignore")
            for token in version.split():
                if token.startswith(("v", "3.", "2.")):
                    return {"available": True, "version": token.strip()}
            return {"available": True, "version": version.strip()[:40]}
    except Exception as exc:
        logger.debug("nuclei check failed: {}".format(exc))
    return {"available": False, "version": ""}


def run_scan(targets, template_paths=None, severities=None, timeout=3600):
    """用 nuclei 扫 targets，返回标准化命中列表。

    targets: URL/host 列表；template_paths 为空则用全部启用模板。
    severities: 严重度过滤（None=不过滤）。命中字段与 nuclei -jsonl 输出对齐。
    """
    if not targets:
        return [], {"skipped": True, "reason": "没有可扫目标"}

    check = check_binary()
    if not check["available"]:
        return [], {"skipped": True, "reason": "nuclei 未安装或不可执行"}

    paths = template_paths if template_paths is not None else enabled_templates()
    if not paths:
        return [], {"skipped": True, "reason": "POC 库中没有启用模板"}

    rand = utils.random_choices()
    target_file = os.path.join(Config.TMP_PATH, "poc_target_{}.txt".format(rand))
    result_file = os.path.join(Config.TMP_PATH, "poc_result_{}.jsonl".format(rand))
    try:
        with open(target_file, "w", encoding="utf-8") as handle:
            for target in targets:
                target = str(target).strip()
                if target:
                    handle.write(target + "\n")

        command = ["nuclei", "-duc", "-silent", "-jsonl",
                   "-l", target_file, "-o", result_file]
        for path in paths:
            command += ["-t", path]
        if severities:
            command += ["-severity", ",".join(s for s in severities if s in ALLOWED_SEVERITIES)]
        logger.info("poc run_scan: {} targets, {} templates".format(len(targets), len(paths)))
        utils.exec_system(command, timeout=timeout)

        findings = []
        if os.path.exists(result_file):
            with open(result_file, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    info = data.get("info") or {}
                    findings.append({
                        "template_url": data.get("template-url", ""),
                        "template_id": data.get("template-id", ""),
                        "name": info.get("name", ""),
                        "severity": str(info.get("severity", "info")).lower(),
                        "matched_at": data.get("matched-at", ""),
                        "curl_command": data.get("curl-command", ""),
                        "target": data.get("host", ""),
                    })
        return findings, {"targets": len(targets), "templates": len(paths)}
    finally:
        for path in (target_file, result_file):
            try:
                if os.path.exists(path):
                    os.unlink(path)
            except OSError as exc:
                logger.warning("poc cleanup {} failed: {}".format(path, exc))


def save_hits(task_id, scope_id, findings):
    """命中落库 poc_result（同任务同模板同 URL 去重）。返回写入数。

    任务重跑/断点恢复会再次命中同一 URL，unique 索引
    (task_id, template_id, matched_at) 是最终兜底：先按已存在键过滤，
    再用 ordered=False 批量插入，撞键不拖垮整批。
    """
    if not findings:
        return 0
    conn = utils.conn_db(HIT_COLLECTION)
    now = utils.curr_date()
    seen = set()
    docs = []
    for item in findings:
        key = (item.get("template_id"), item.get("matched_at"))
        if key in seen:
            continue
        seen.add(key)
        docs.append({
            "task_id": task_id,
            "scope_id": scope_id,
            "target": item.get("target"),
            "template_id": item.get("template_id"),
            "template_url": item.get("template_url"),
            "name": item.get("name"),
            "severity": item.get("severity", "info"),
            "matched_at": item.get("matched_at"),
            "curl_command": item.get("curl_command"),
            "create_date": now,
        })
    existing = set()
    for item in conn.find(
            {"task_id": task_id},
            {"_id": 0, "template_id": 1, "matched_at": 1}):
        existing.add((item.get("template_id"), item.get("matched_at")))
    docs = [d for d in docs
            if (d["template_id"], d["matched_at"]) not in existing]
    if not docs:
        return 0
    try:
        result = conn.insert_many(docs, ordered=False)
        return len(result.inserted_ids)
    except BulkWriteError as exc:
        # 并发写撞唯一索引：非重复文档已落库，取实际写入数
        return int(exc.details.get("nInserted") or 0)
