from flask_restx import Namespace, Resource, fields

from . import ARLResource, SEARCH_FIELDS_REGISTRY
from app.utils import auth

ns = Namespace('meta', description="前端契约元数据")


@ns.route('/search_fields/')
class SearchFields(ARLResource):
    search_fields_model = ns.model('SearchFieldsBody', {
        'resource': fields.String(description="资源名（site/domain/...），缺省返回全部"),
    })

    @auth
    def get(self):
        """检索契约：各资源可筛选字段 + keyword 覆盖字段。

        前端筛选器按此渲染，后端白名单新增字段后前端自动可见，
        不再出现"前端发了、后端静默丢弃"的死筛选。
        """
        from flask import request

        resource = request.args.get("resource", "").strip()
        if resource:
            return {"code": 200, "message": "success", "data": {
                "resource": resource,
                "schema": SEARCH_FIELDS_REGISTRY.get(resource, {})}}
        return {"code": 200, "message": "success",
                "data": {"schema": SEARCH_FIELDS_REGISTRY}}
