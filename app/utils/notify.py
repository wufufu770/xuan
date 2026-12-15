"""统一告警分发入口。

遍历所有已配置渠道（钉钉/飞书/企业微信/邮件/通用 Webhook）发送同一条告警，
复用 utils.push 现有发送函数；渠道间互不影响，整体永不抛异常——
告警是旁路能力，绝不能反过来打断扫描/调度主流程。

配置即时读取：notify_config 保存只落盘 config.yaml，Config 类属性是
import 时的一次性快照（web/worker 常驻进程不会自动重载），因此发送时
直读 yaml，保存即生效；读失败回落启动时快照。
"""

import os

import requests
import yaml

from app.config import Config, basedir
from app.utils import get_logger
from . import push

logger = get_logger()

WEBHOOK_TIMEOUT = 10


def _is_set(value):
    return bool(str(value or "").strip())


def _fresh_settings():
    """config.yaml 即时读取；yaml 段缺失/读失败时回落 Config 启动快照。"""
    path = os.path.join(basedir, "config.yaml")
    data = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except Exception as exc:
        logger.warning("notify read config.yaml failed, "
                       "fallback to boot-time config: %s", exc)

    def pick(section, key, fallback):
        try:
            value = (data.get(section) or {}).get(key) if section else data.get(key)
        except AttributeError:
            value = None
        if value is None or str(value).strip() == "":
            return fallback
        return value

    return {
        "dingding_token": pick("DINGDING", "ACCESS_TOKEN", Config.DINGDING_ACCESS_TOKEN),
        "dingding_secret": pick("DINGDING", "SECRET", Config.DINGDING_SECRET),
        "feishu_webhook": pick("FEISHU", "WEBHOOK_URL", Config.FEISHU_WEBHOOK),
        "feishu_secret": pick("FEISHU", "SECRET", Config.FEISHU_SECRET),
        "wxwork": pick(None, "WX_WORK_WEBHOOK", Config.WX_WORK_WEBHOOK),
        "webhook_url": pick("WEBHOOK", "URL", Config.WEB_HOOK_URL),
        "webhook_token": pick("WEBHOOK", "TOKEN", Config.WEB_HOOK_TOKEN),
        "email_host": pick("EMAIL", "HOST", Config.EMAIL_HOST),
        "email_port": pick("EMAIL", "PORT", Config.EMAIL_PORT),
        "email_user": pick("EMAIL", "USERNAME", Config.EMAIL_USERNAME),
        "email_pass": pick("EMAIL", "PASSWORD", Config.EMAIL_PASSWORD),
        "email_to": pick("EMAIL", "TO", Config.EMAIL_TO),
    }


def _send_webhook(title, markdown, settings):
    """通用 Webhook：POST JSON {title, content, token}，适配自建接收端。"""
    url = settings["webhook_url"]
    headers = {}
    if _is_set(settings["webhook_token"]):
        headers["Token"] = settings["webhook_token"]
    resp = requests.post(url, timeout=WEBHOOK_TIMEOUT,
                         json={"title": title, "content": markdown},
                         headers=headers)
    return resp.status_code == 200


def send_alert(title, markdown=""):
    """向全部已配置渠道发送告警。返回 {渠道: 是否成功/已跳过}。"""
    body = markdown or title
    results = {}
    settings = _fresh_settings()

    try:
        if _is_set(settings["dingding_token"]) and _is_set(settings["dingding_secret"]):
            data = push.dingding_send(
                msg=body, access_token=settings["dingding_token"],
                secret=settings["dingding_secret"], msgtype="markdown", title=title)
            results["dingding"] = bool(data and data.get("errcode", -1) == 0)
        else:
            results["dingding"] = "skipped"
    except Exception as exc:
        logger.warning("notify dingding failed: %s", exc)
        results["dingding"] = False

    try:
        if _is_set(settings["feishu_webhook"]):
            data = push.feishu_send(msg=body, webhook_url=settings["feishu_webhook"],
                                    secret=settings["feishu_secret"], title=title)
            results["feishu"] = bool(data and data.get("code", -1) == 0)
        else:
            results["feishu"] = "skipped"
    except Exception as exc:
        logger.warning("notify feishu failed: %s", exc)
        results["feishu"] = False

    try:
        if _is_set(settings["wxwork"]):
            data = push.wx_work_send(msg=body, webhook_url=settings["wxwork"])
            results["wxwork"] = bool(data)
        else:
            results["wxwork"] = "skipped"
    except Exception as exc:
        logger.warning("notify wxwork failed: %s", exc)
        results["wxwork"] = False

    try:
        if _is_set(settings["webhook_url"]):
            results["webhook"] = _send_webhook(title, body, settings)
        else:
            results["webhook"] = "skipped"
    except Exception as exc:
        logger.warning("notify webhook failed: %s", exc)
        results["webhook"] = False

    try:
        if _is_set(settings["email_host"]) and _is_set(settings["email_user"]) \
                and _is_set(settings["email_pass"]):
            push.send_email(host=settings["email_host"], port=settings["email_port"],
                            mail=settings["email_user"],
                            password=settings["email_pass"], to=settings["email_to"],
                            title=title, html="<pre>{}</pre>".format(body))
            results["email"] = True
        else:
            results["email"] = "skipped"
    except Exception as exc:
        logger.warning("notify email failed: %s", exc)
        results["email"] = False

    logger.info("alert sent: %s %s", title, results)
    return results
