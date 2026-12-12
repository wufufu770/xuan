import os
from urllib.parse import urlparse

from xing.core import PluginType, PluginRunner
from xing.utils import load_plugins
from xing.conf import Conf as npoc_conf
from app import utils
from app.config import Config

logger = utils.get_logger()


class NPoC(object):
    """仅承载协议/服务识别，不加载漏洞 PoC 或弱口令插件。"""

    def __init__(self, concurrency=6, tmp_dir="./"):
        self.concurrency = concurrency
        self.tmp_dir = tmp_dir
        self._plugins = None

    @property
    def plugins(self) -> list:
        if self._plugins is None:
            plugins = load_plugins(os.path.join(
                npoc_conf.PROJECT_DIRECTORY, "plugins", "sniffer"))
            self._plugins = [
                plugin for plugin in plugins
                if plugin.plugin_type == PluginType.SNIFFER
            ]
        return self._plugins

    def run_sniffer(self, targets):
        if not targets:
            return []

        npoc_conf.SAVE_TEXT_RESULT_FILENAME = ""
        random_file = os.path.join(
            self.tmp_dir, "npoc_result_{}.txt".format(utils.random_choices()))
        npoc_conf.SAVE_JSON_RESULT_FILENAME = random_file
        runner = PluginRunner.PluginRunner(
            plugins=self.plugins,
            targets=targets,
            concurrency=self.concurrency,
        )
        runner.run()

        result = []
        if not os.path.exists(random_file):
            return result
        for item in utils.load_file(random_file):
            import json
            result.append(json.loads(item))
        os.unlink(random_file)
        return result


def run_sniffer(targets):
    new_targets = []
    for target in targets:
        target = target.strip()
        if target.endswith(":80") or target.endswith(":443"):
            continue
        new_targets.append(target)

    if not new_targets:
        return []

    items = NPoC(concurrency=15, tmp_dir=Config.TMP_PATH).run_sniffer(new_targets)
    ret = []
    for item in items:
        target = item["verify_data"]
        if "://" not in target:
            continue
        parsed = urlparse(target)
        if not parsed.scheme or not parsed.hostname or parsed.port is None:
            continue
        ret.append({
            "scheme": parsed.scheme,
            "host": parsed.hostname,
            "port": str(parsed.port),
            "target": target,
        })
    return ret
