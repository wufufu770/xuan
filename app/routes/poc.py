# -*- coding:UTF-8 -*-
"""nuclei 模板 POC 库管理：导入/列表/启停/删除/单模板试跑，命中查询。"""

from bson.objectid import ObjectId
from flask_restx import fields, Namespace, reqparse

from app.utils import auth, conn_db, get_logger
from . import ARLResource
from app.services import poc_library

ns = Namespace('poc', description="POC 库（nuclei 模板）")
logger = get_logger()


def _ret(data=None, message="success", code=200):
    return {"code": code, "message": message, "data": data or {}}


add_model = ns.model('PocAdd', {
    'content': fields.String(required=True, description="nuclei 模板 YAML 全文"),
    'filename': fields.String(description="展示文件名（缺省用 template_id.yaml）"),
})

delete_model = ns.model('PocDelete', {
    'ids': fields.List(fields.String, required=True, description="索引 _id 列表"),
})

enable_model = ns.model('PocEnable', {
    'id': fields.String(required=True, description="索引 _id"),
    'enabled': fields.Boolean(default=True),
})

import_dir_model = ns.model('PocImportDir', {
    'path': fields.String(required=True, description="服务器上的模板目录（递归导入 .yaml/.yml）"),
})

test_model = ns.model('PocTest', {
    'id': fields.String(required=True, description="模板索引 _id"),
    'target': fields.String(required=True, description="试跑目标 URL，例如 https://example.com"),
})

search_parser = reqparse.RequestParser()
search_parser.add_argument('keyword', location='args')
search_parser.add_argument('severity', location='args')
search_parser.add_argument('tag', location='args')
search_parser.add_argument('enabled', location='args', choices=("true", "false"))
search_parser.add_argument('limit', location='args', default=50)


def _query_from_args(args):
    query = {}
    keyword = str(args.get('keyword') or '').strip()
    if keyword:
        regex = {"$regex": keyword, "$options": "i"}
        query["$or"] = [
            {"template_id": regex},
            {"name": regex},
            {"tags": regex},
            {"cve_ids": regex},
        ]
    severity = str(args.get('severity') or '').strip().lower()
    if severity:
        query["severity"] = severity
    tag = str(args.get('tag') or '').strip()
    if tag:
        query["tags"] = tag
    enabled = str(args.get('enabled') or '').strip().lower()
    if enabled in ("true", "false"):
        query["enabled"] = enabled == "true"
    return query


@ns.route('/list/')
class PocList(ARLResource):
    @auth
    def get(self):
        """模板列表（?keyword=&severity=&tag=&enabled=&limit=，上限 500）"""
        args = search_parser.parse_args()
        try:
            limit = min(max(int(args.get('limit') or 50), 1), 500)
        except (TypeError, ValueError):
            limit = 50
        query = _query_from_args(args)
        conn = conn_db(poc_library.TEMPLATE_COLLECTION)
        total = conn.count_documents(query)
        items = []
        for doc in conn.find(query).sort([("severity_order", 1), ("template_id", 1)]).limit(limit):
            doc["_id"] = str(doc["_id"])
            doc.pop("path", None)
            items.append(doc)
        return _ret({"items": items, "total": total})


@ns.route('/add/')
class PocAdd(ARLResource):
    @auth
    @ns.expect(add_model)
    def post(self):
        """导入单个模板（YAML 全文）"""
        args = self.parse_args(add_model)
        try:
            index_id, template_id, created = poc_library.import_template(
                str(args.get('content') or ''), filename=str(args.get('filename') or '') or None)
        except ValueError as exc:
            return _ret({"error": str(exc)}, message=str(exc), code=400)
        return _ret({"id": index_id, "template_id": template_id, "created": created},
                    message="导入成功" if created else "模板已更新（同 id 覆盖）")


@ns.route('/import_dir/')
class PocImportDir(ARLResource):
    @auth
    @ns.expect(import_dir_model)
    def post(self):
        """从服务器目录批量导入模板"""
        args = self.parse_args(import_dir_model)
        path = str(args.get('path') or '').strip()
        try:
            result = poc_library.import_dir(path)
        except ValueError as exc:
            return _ret({"error": str(exc)}, message=str(exc), code=400)
        except Exception as exc:
            logger.warning("poc import_dir failed: {}".format(exc))
            return _ret({"error": str(exc)}, message="导入失败", code=500)
        return _ret(result, message="导入完成：新增 {imported} 更新 {updated} 失败 {failed}".format(**result))


@ns.route('/delete/')
class PocDelete(ARLResource):
    @auth
    @ns.expect(delete_model)
    def post(self):
        """批量删除模板（索引 + 磁盘文件）"""
        args = self.parse_args(delete_model)
        ids = args.get('ids') or []
        deleted = poc_library.delete_templates(ids)
        return _ret({"deleted": deleted}, message="已删除 {} 个模板".format(deleted))


@ns.route('/set_enable/')
class PocSetEnable(ARLResource):
    @auth
    @ns.expect(enable_model)
    def post(self):
        """启用/停用模板（停用后任务扫描不加载）"""
        args = self.parse_args(enable_model)
        ok = poc_library.set_enabled(args.get('id'), bool(args.get('enabled', True)))
        if not ok:
            return _ret({"error": "模板不存在"}, message="模板不存在", code=404)
        return _ret({"enabled": bool(args.get('enabled', True))},
                    message="已启用" if args.get('enabled', True) else "已停用")


@ns.route('/detail/')
class PocDetail(ARLResource):
    @auth
    def get(self):
        """模板详情（含 YAML 原文，?id=）"""
        parser = reqparse.RequestParser()
        parser.add_argument('id', required=True, location='args')
        raw_id = parser.parse_args().get('id')
        conn = conn_db(poc_library.TEMPLATE_COLLECTION)
        try:
            doc = conn.find_one({"_id": ObjectId(str(raw_id))})
        except Exception:
            doc = None
        if not doc:
            return _ret({"error": "模板不存在"}, message="模板不存在", code=404)
        doc["_id"] = str(doc["_id"])
        yaml_content = ""
        path = doc.get("path")
        if path:
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    yaml_content = handle.read()
            except OSError as exc:
                yaml_content = ""
                logger.warning("poc detail read {} failed: {}".format(path, exc))
        doc.pop("path", None)
        return _ret({"template": doc, "yaml": yaml_content})


@ns.route('/stats/')
class PocStats(ARLResource):
    @auth
    def get(self):
        """库概览：总数/启用数/严重度分布/热门标签"""
        conn = conn_db(poc_library.TEMPLATE_COLLECTION)
        total = conn.count_documents({})
        enabled = conn.count_documents({"enabled": True})
        by_severity = {}
        for row in conn.aggregate([{"$group": {"_id": "$severity", "n": {"$sum": 1}}}]):
            by_severity[row["_id"] or "unknown"] = row["n"]
        top_tags = []
        for row in conn.aggregate([
                {"$unwind": "$tags"},
                {"$group": {"_id": "$tags", "n": {"$sum": 1}}},
                {"$sort": {"n": -1}},
                {"$limit": 15}]):
            top_tags.append({"tag": row["_id"], "count": row["n"]})
        return _ret({"total": total, "enabled": enabled,
                     "by_severity": by_severity, "top_tags": top_tags})


@ns.route('/binary/')
class PocBinary(ARLResource):
    @auth
    def get(self):
        """nuclei 引擎可用性与版本"""
        return _ret(poc_library.check_binary())


@ns.route('/test/')
class PocTest(ARLResource):
    @auth
    @ns.expect(test_model)
    def post(self):
        """单模板试跑：对目标跑一个模板，返回命中（上限 100 秒）"""
        args = self.parse_args(test_model)
        raw_id = str(args.get('id') or '')
        target = str(args.get('target') or '').strip()
        conn = conn_db(poc_library.TEMPLATE_COLLECTION)
        try:
            doc = conn.find_one({"_id": ObjectId(raw_id)})
        except Exception:
            doc = None
        if not doc or not doc.get("path"):
            return _ret({"error": "模板不存在"}, message="模板不存在", code=404)
        if not target:
            return _ret({"error": "目标不能为空"}, message="目标不能为空", code=400)
        findings, meta = poc_library.run_scan(
            [target], template_paths=[doc["path"]], timeout=100)
        return _ret({"findings": findings[:50], "meta": meta},
                    message="命中 {} 条".format(len(findings)) if findings else "未命中")


hits_parser = reqparse.RequestParser()
hits_parser.add_argument('task_id', location='args')
hits_parser.add_argument('scope_id', location='args')
hits_parser.add_argument('severity', location='args')
hits_parser.add_argument('limit', location='args', default=50)


@ns.route('/hits/')
class PocHits(ARLResource):
    @auth
    def get(self):
        """命中结果查询（?task_id=&scope_id=&severity=&limit=，上限 500）"""
        args = hits_parser.parse_args()
        try:
            limit = min(max(int(args.get('limit') or 50), 1), 500)
        except (TypeError, ValueError):
            limit = 50
        query = {}
        for key in ("task_id", "scope_id", "severity"):
            value = str(args.get(key) or '').strip()
            if value:
                query[key] = value.lower() if key == "severity" else value
        conn = conn_db(poc_library.HIT_COLLECTION)
        total = conn.count_documents(query)
        items = []
        for doc in conn.find(query).sort("_id", -1).limit(limit):
            doc["_id"] = str(doc["_id"])
            items.append(doc)
        return _ret({"items": items, "total": total})
