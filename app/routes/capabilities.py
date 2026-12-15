from flask_restx import Namespace, Resource

from . import ARLResource
from app.utils import auth
from app import capabilities

ns = Namespace('capabilities', description="平台能力自检")


@ns.route('/')
class CapabilitiesRoot(ARLResource):
    @auth
    def get(self):
        """功能能力自检：二进制 / 出站网络 / AI 配置 / POC 模板库。

        建任务页据此置灰依赖缺失的开关；unexposed_backends 列出后端
        已实现但尚无前端入口的功能，供决策补 UI 或确认废弃。
        """
        from flask import request

        force = request.args.get("force", "").strip() in ("1", "true")
        return {"code": 200, "message": "success",
                "data": capabilities.get_capabilities(force=force)}


@ns.route('/<string:cap_id>/')
class CapabilityDetail(ARLResource):
    @auth
    def get(self, cap_id):
        """单个能力可用性（capability_ok 对未登记能力默认可用）"""
        return {"code": 200, "message": "success", "data": {
            "id": cap_id,
            "ok": capabilities.capability_ok(cap_id),
        }}
