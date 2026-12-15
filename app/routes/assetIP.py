import re
from bson import ObjectId
from flask_restx import Resource, Api, reqparse, fields, Namespace
from app.utils import get_logger, auth
from . import base_query_fields, ARLResource, get_arl_parser
from app.modules import ErrorMsg
from app import utils

ns = Namespace('asset_ip', description="资产组IP信息")

logger = get_logger()

base_search_fields = {
    'ip': fields.String(required=False, description="IP"),
    'domain': fields.String(description="域名"),
    'keyword': fields.String(description="全局关键词(IP/域名/端口/服务/CDN)"),
    'port_info.port_id': fields.Integer(description="端口号"),
    'port_info.service_name': fields.String(description="系统服务名称"),
    'port_info.version': fields.String(description="系统服务版本"),
    'port_info.product': fields.String(description="产品"),
    'os_info.name': fields.String(description="操作系统名称"),
    "task_id": fields.String(description="任务ID"),
    "update_date__dgt": fields.String(description="更新时间大于"),
    "update_date__dlt": fields.String(description="更新时间小于"),
    "scope_id": fields.String(description="资产范围ID"),
    "ip_type": fields.String(description="IP类型，公网(PUBLIC)和内网(PRIVATE)"),
    "cdn_name": fields.String(description="CDN 厂商名称")
}

base_search_fields.update(base_query_fields)


class AssetIPResource(ARLResource):
    CONSUMED_PARAMS = ("keyword",)

    def build_db_query(self, args):
        args = dict(args or {})
        keyword = str(args.pop("keyword", "") or "").strip()
        query = super().build_db_query(args)
        if keyword:
            regex = {"$regex": re.escape(keyword), "$options": "i"}
            query.setdefault("$and", []).append({"$or": [
                {field: regex}
                for field in (
                    "ip", "domain", "port_info.port_id",
                    "port_info.service_name", "cdn_name",
                )
            ]})
        return query


@ns.route('/')
class ARLAssetIP(AssetIPResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        IP信息查询
        """
        args = self.parser.parse_args()
        data = self.build_data(args=args, collection='ip')

        return data


@ns.route('/export/')
class ARLAssetIPExport(AssetIPResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        资产分组端口导出
        """
        args = self.parser.parse_args()
        response = self.send_export_file(args=args, _type="asset_ip")

        return response


@ns.route('/export_ip/')
class ARLIPExportIp(AssetIPResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        从 资产分组 IP 中导出 IP
        """
        args = self.parser.parse_args()
        response = self.send_export_file_attr(args=args, collection="ip", field="ip")

        return response


@ns.route('/export_domain/')
class ARLIPExportIp(AssetIPResource):
    parser = get_arl_parser(base_search_fields, location='args')

    @auth
    @ns.expect(parser)
    def get(self):
        """
        从 资产分组 IP 中导出 域名
        """
        args = self.parser.parse_args()
        response = self.send_export_file_attr(args=args, collection="ip", field="domain")

        return response


delete_ip_fields = ns.model('deleteAssetIP',  {
    '_id': fields.List(fields.String(required=True, description="数据_id"))
})


@ns.route('/delete/')
class DeleteARLAssetIP(ARLResource):
    @auth
    @ns.expect(delete_ip_fields)
    def post(self):
        """
        删除资产组中的IP
        """
        args = self.parse_args(delete_ip_fields)
        id_list = args.pop('_id', "")
        for _id in id_list:
            query = {'_id': ObjectId(_id)}
            utils.conn_db('asset_ip').delete_one(query)

        return utils.build_ret(ErrorMsg.Success, {'_id': id_list})