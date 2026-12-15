import re
from flask_restx import fields, Namespace
from app.utils import get_logger, auth
from . import base_query_fields, ARLResource, get_arl_parser
from bson import ObjectId
from app.modules import ErrorMsg
from app import utils

ns = Namespace('asset_wih', description="资产组 WEB Info Hunter 信息")

logger = get_logger()

base_search_fields = {
    'record_type': fields.String(required=False, description="记录类型"),
    'record_type__neq': fields.String(required=False, description="记录类型不等于（全匹配）"),
    'record_type__not': fields.String(required=False, description="记录类型不包含"),
    'content': fields.String(description="内容"),
    'source': fields.String(description="来源（匹配 source/sources 数组）"),
    'collector': fields.String(description="采集器（匹配 collector/collectors 数组）"),
    'site': fields.String(description="站点URL"),
    'keyword': fields.String(description="全局关键词(内容/记录类型/采集器/站点)"),
    'url_site': fields.String(description="URL 归属站点"),
    'discovered_from': fields.String(description="发现来源站点"),
    'evidence_type': fields.String(description="证据类型"),
    'task_id': fields.String(description="任务 ID（兼容 task_ids 归属）"),
    "update_date__dgt": fields.String(description="更新时间大于"),
    "update_date__dlt": fields.String(description="更新时间小于"),
    'scope_id': fields.String(description="范围 ID")
}


base_search_fields.update(base_query_fields)


class AssetWihResource(ARLResource):
    CONSUMED_PARAMS = ("keyword",)

    def build_db_query(self, args):
        args = dict(args or {})
        keyword = str(args.pop("keyword", "") or "").strip()
        query = super().build_db_query(args)
        if keyword:
            regex = {"$regex": re.escape(keyword), "$options": "i"}
            query.setdefault("$and", []).append({"$or": [
                {field: regex}
                for field in ("content", "record_type", "collector", "site")
            ]})
        return query

    def build_data(self, args=None, collection=None, base_query=None):
        if collection != 'asset_wih':
            return super().build_data(args=args, collection=collection, base_query=base_query)

        default_field = self.get_default_field(args)
        page = default_field.get("page", 1)
        size = default_field.get("size", 10)
        orderby_list = default_field.get('order', [("_id", -1)])
        query = self.build_db_query(args)
        if base_query:
            query = ({"$and": [query, base_query]} if query else dict(base_query))

        match = {"$match": query}
        stages = [match]
        projection = self.get_find_projection(args, collection)
        if projection:
            stages.append({"$project": projection})

        dedupe_key = {"$ifNull": [
            "$asset_hash",
            {"$concat": [
                {"$toString": {"$ifNull": ["$record_type", ""]}},
                "|",
                {"$toString": {"$ifNull": ["$content", ""]}},
            ]},
        ]}
        pipeline = stages + [
            {"$set": {"__source_priority": 0}},
            {"$unionWith": {
                "coll": "wih",
                "pipeline": stages + [{"$set": {"__source_priority": 1}}],
            }},
            {"$sort": {"__source_priority": 1}},
            {"$group": {"_id": dedupe_key, "doc": {"$first": "$$ROOT"}}},
            {"$replaceRoot": {"newRoot": "$doc"}},
            {"$unset": "__source_priority"},
            {"$facet": {
                "items": [
                    {"$sort": dict(orderby_list)},
                    {"$skip": size * (page - 1)},
                    {"$limit": size},
                ],
                "total": [{"$count": "count"}],
            }},
        ]
        result = list(utils.conn_db('asset_wih').aggregate(pipeline, allowDiskUse=True))
        facet = result[0] if result else {"items": [], "total": []}
        total = facet.get("total") or []
        count = total[0].get("count", 0) if total else 0
        return {
            "page": page,
            "size": size,
            "total": count,
            "items": self.build_return_items(facet.get("items") or []),
            "query": self.serialize_query_value(query),
            "code": 200,
        }


@ns.route('/')
class ARLAssetWebInfoHunter(AssetWihResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        资产组 WEB Info Hunter 信息查询
        """
        args = self.parser.parse_args()
        # 只读合并资产组规范记录与历史任务级 WIH，避免历史数据整页隐藏。
        data = self.build_data(args=args, collection='asset_wih')

        return data


@ns.route('/export/')
class ARLAssetWIHExport(AssetWihResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        资产分组 WIH 导出
        """
        args = self.parser.parse_args()
        response = self.send_export_file(args=args, _type="asset_wih")

        return response


delete_asset_wih_fields = ns.model('deleteAssetWih',  {
    '_id': fields.List(fields.String(required=True, description="数据_id"))
})


@ns.route('/delete/')
class DeleteARLAssetWIH(ARLResource):
    @auth
    @ns.expect(delete_asset_wih_fields)
    def post(self):
        """
        删除资产组中的 wih 数据
        """
        args = self.parse_args(delete_asset_wih_fields)
        id_list = args.pop('_id', "")
        for _id in id_list:
            query = {'_id': ObjectId(_id)}
            utils.conn_db('asset_wih').delete_one(query)

        return utils.build_ret(ErrorMsg.Success, {'_id': id_list})

