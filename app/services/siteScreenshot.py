import base64
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.request

from app import utils
from app.config import Config
from .baseThread import BaseThread


logger = utils.get_logger()

# CDP 通道依赖 websocket-client。本环境的 chrome CLI --screenshot 会在
# 导航完成后无限等待退出（PNG 只在进程退出时落盘），所以容器环境必须走
# CDP：起 chrome(调试端口 0) → DevToolsActivePort 拿端口 → Page.navigate
# → Page.captureScreenshot → killpg。无 websocket-client 时回退旧 CLI 路径。
try:
    import websocket  # websocket-client
    _HAS_WEBSOCKET = True
except ImportError:
    _HAS_WEBSOCKET = False


class SiteScreenshot(BaseThread):
    def __init__(self, sites, concurrency=3, capture_dir="./"):
        configured_concurrency = max(int(getattr(
            Config, "SCREENSHOT_CONCURRENCY", 2) or 2), 1)
        super().__init__(
            sites,
            concurrency=max(1, min(int(concurrency or 1), configured_concurrency)),
        )
        self.capture_dir = capture_dir
        self.screenshot_map = {}
        self.failure_map = {}
        self._result_lock = threading.Lock()
        os.makedirs(self.capture_dir, 0o777, True)

    def _record_failure(self, site, reason):
        with self._result_lock:
            self.failure_map[site] = str(reason or "screenshot_failed")[:500]

    def _chrome_base_args(self):
        return [
            "--headless=new",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-sync",
            "--disable-breakpad",
            "--hide-scrollbars",
            "--ignore-certificate-errors",
            "--no-first-run",
            "--window-size=1440,900",
        ]

    def _work_cdp(self, chrome_path, site, file_name, profile_dir, timeout):
        """经 DevTools 协议导航并截图。成功返回 True，失败记录原因返回 False。"""
        import websocket

        cmd_parameters = [
            chrome_path,
            *self._chrome_base_args(),
            "--remote-allow-origins=*",
            "--remote-debugging-port=0",
            "--user-data-dir={}".format(profile_dir),
            "about:blank",
        ]
        proc = subprocess.Popen(
            cmd_parameters,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        ws = None
        try:
            # chrome 把监听端口写进 <user-data-dir>/DevToolsActivePort 首行
            deadline = time.time() + min(15, max(timeout // 3, 8))
            devtools_port = 0
            while time.time() < deadline:
                port_file = os.path.join(profile_dir, "DevToolsActivePort")
                if os.path.isfile(port_file):
                    try:
                        with open(port_file) as f:
                            first = f.readline().strip()
                        if first.isdigit():
                            devtools_port = int(first)
                            break
                    except OSError:
                        pass
                time.sleep(0.3)
            if not devtools_port:
                self._record_failure(site, "chromium_devtools_no_port")
                return False

            # 拿首个 page target
            deadline = time.time() + 10
            target = None
            while time.time() < deadline:
                try:
                    req = urllib.request.urlopen(
                        "http://127.0.0.1:{}/json/list".format(devtools_port),
                        timeout=3,
                    )
                    targets = json.loads(req.read().decode("utf-8", "ignore"))
                    pages = [t for t in targets if t.get("type") == "page"]
                    if pages:
                        target = pages[0]
                        break
                except Exception:
                    pass
                time.sleep(0.3)
            if not target:
                self._record_failure(site, "chromium_devtools_no_target")
                return False

            ws = websocket.WebSocket(timeout=10)
            ws.connect(target.get("webSocketDebuggerUrl"))

            state = {"msg_id": 0}

            def rpc(method, params=None):
                state["msg_id"] += 1
                ws.send(json.dumps({
                    "id": state["msg_id"],
                    "method": method,
                    "params": params or {},
                }))
                return state["msg_id"]

            def wait_response(msg_id, deadline_ts):
                while time.time() < deadline_ts:
                    ws.settimeout(max(0.5, deadline_ts - time.time()))
                    try:
                        msg = json.loads(ws.recv())
                    except Exception:
                        return None
                    if msg.get("id") == msg_id:
                        return msg
                return None

            rpc("Page.enable")
            if wait_response(state["msg_id"], time.time() + 10) is None:
                self._record_failure(site, "chromium_page_enable_timeout")
                return False

            nav_id = rpc("Page.navigate", {"url": site})
            if wait_response(nav_id, time.time() + 10) is None:
                self._record_failure(site, "chromium_navigate_rejected")
                return False

            # 等 load 事件（deadline 全局共享，导航慢就少截图后静置时间）
            deadline = time.time() + max(timeout - 8, 5)
            loaded = False
            while time.time() < deadline:
                ws.settimeout(max(0.5, deadline - time.time()))
                try:
                    msg = json.loads(ws.recv())
                except Exception:
                    break
                if msg.get("method") == "Page.loadEventFired":
                    loaded = True
                    break
            # 未等到 load 也继续截（ SPA/慢站至少给个首屏）；再静置 2.5s 渲染
            time.sleep(2.5)

            shot_id = rpc("Page.captureScreenshot", {"format": "png"})
            resp = wait_response(shot_id, time.time() + 15)
            if not resp or not resp.get("result", {}).get("data"):
                self._record_failure(
                    site, "chromium_capture_failed: {}".format(
                        json.dumps(resp or {})[:200]))
                return False
            with open(file_name, "wb") as f:
                f.write(base64.b64decode(resp["result"]["data"]))
            if not os.path.isfile(file_name) or os.path.getsize(file_name) <= 0:
                self._record_failure(site, "chromium_empty_capture")
                return False
            with self._result_lock:
                self.screenshot_map[site] = file_name
            return True
        except Exception as exc:
            self._record_failure(site, "chromium_cdp_error: {}".format(exc))
            return False
        finally:
            if ws is not None:
                try:
                    ws.close()
                except Exception:
                    pass
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass

    def _work_cli(self, chrome_path, site, file_name, profile_dir, timeout):
        """历史 CLI 路径：仅给没有 websocket-client 的旧环境兜底。"""
        cmd_parameters = [
            chrome_path,
            *self._chrome_base_args(),
            "--virtual-time-budget=10000",
            "--user-data-dir={}".format(profile_dir),
            "--screenshot={}".format(file_name),
            site,
        ]
        logger.debug("screenshot {}".format(site))
        try:
            result = subprocess.run(
                cmd_parameters,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
            if (
                result.returncode != 0 or
                not os.path.isfile(file_name) or
                os.path.getsize(file_name) <= 0
            ):
                stderr = result.stderr.decode("utf-8", errors="replace").strip()
                reason = "chromium_exit_{}".format(result.returncode)
                if stderr:
                    reason = "{}: {}".format(reason, stderr[-300:])
                self._record_failure(site, reason)
                try:
                    os.remove(file_name)
                except OSError:
                    pass
                return
            with self._result_lock:
                self.screenshot_map[site] = file_name
        except subprocess.TimeoutExpired:
            self._record_failure(site, "chromium_timeout_{}s".format(timeout))
        except OSError as exc:
            self._record_failure(site, exc)

    def work(self, site):
        chrome_path = str(getattr(Config, "KATANA_CHROME_PATH", "") or "").strip()
        if not chrome_path or not os.path.isfile(chrome_path):
            self._record_failure(site, "chromium_not_found")
            return

        file_name = os.path.join(
            self.capture_dir, "{}.png".format(self.gen_filename(site)))
        profile_dir = tempfile.mkdtemp(prefix="arl-screenshot-")
        timeout = max(int(getattr(Config, "SCREENSHOT_TIMEOUT", 45) or 45), 5)
        try:
            if _HAS_WEBSOCKET:
                self._work_cdp(chrome_path, site, file_name, profile_dir, timeout)
            else:
                self._work_cli(chrome_path, site, file_name, profile_dir, timeout)
        finally:
            shutil.rmtree(profile_dir, ignore_errors=True)

    def gen_filename(self, site):
        filename = site.replace("://", "_")
        return re.sub(r"[^\w\-_. ]", "_", filename)

    def run(self):
        started_at = time.time()
        logger.info("start screenshot targets:{} concurrency:{}".format(
            len(self.targets), self.concurrency))
        self._run()
        elapsed = time.time() - started_at
        logger.info(
            "end screenshot success:{} failed:{} elapsed:{:.2f}".format(
                len(self.screenshot_map), len(self.failure_map), elapsed))
        return {
            "input_count": len(self.targets),
            "output_count": len(self.screenshot_map),
            "failed_count": len(self.failure_map),
            "failed_sites": sorted(self.failure_map)[:20],
            "elapsed": elapsed,
        }


def site_screenshot(sites, concurrency=3, capture_dir="./"):
    screenshot = SiteScreenshot(
        sites,
        concurrency=concurrency,
        capture_dir=capture_dir,
    )
    return screenshot.run()
