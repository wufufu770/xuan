import hashlib
import ipaddress
import os
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from requests.exceptions import RequestException

from app import utils
from app.config import Config
from app.services.pathDiscovery import resolve_redirect_location

logger = utils.get_logger()

_CIRCUIT = {}
_CIRCUIT_LOCK = threading.Lock()
_CIRCUIT_TTL_SECONDS = 300
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def reset_httpx_circuit():
    with _CIRCUIT_LOCK:
        _CIRCUIT.clear()


def mark_httpx_cli_healthy(binary):
    with _CIRCUIT_LOCK:
        _CIRCUIT[str(binary)] = {
            "healthy": True,
            "expires_at": time.time() + _CIRCUIT_TTL_SECONDS,
            "reason": "",
        }


def mark_httpx_cli_failed(binary, reason):
    reason = str(reason or "httpx startup failed")[:500]
    with _CIRCUIT_LOCK:
        _CIRCUIT[str(binary)] = {
            "healthy": False,
            "expires_at": time.time() + _CIRCUIT_TTL_SECONDS,
            "reason": reason,
        }
    logger.warning("httpx CLI circuit opened binary:{} reason:{}".format(binary, reason))


def _stop_process(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    try:
        proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.communicate()


def _preflight_httpx(binary, timeout=8):
    command = [str(binary), "-json", "-silent", "-timeout", "5"]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        text=True,
    )
    try:
        _stdout, stderr = proc.communicate(input="", timeout=max(int(timeout), 1))
    except subprocess.TimeoutExpired:
        _stop_process(proc)
        raise RuntimeError("httpx startup preflight timed out")
    if proc.returncode not in (0, None):
        raise RuntimeError("httpx startup preflight exit {}: {}".format(
            proc.returncode, str(stderr or "").strip()[-200:]))


def should_use_python_httpx(binary):
    binary = str(binary or "")
    now = time.time()
    with _CIRCUIT_LOCK:
        cached = _CIRCUIT.get(binary)
        if cached and cached.get("expires_at", 0) > now:
            return not cached.get("healthy", False)
    try:
        _preflight_httpx(binary)
    except Exception as exc:
        mark_httpx_cli_failed(binary, exc)
        return True
    mark_httpx_cli_healthy(binary)
    return False


def _parse_ports(ports):
    if not ports:
        return [80, 443]
    if isinstance(ports, int):
        return [ports] if 0 < ports <= 65535 else []
    values = set()
    for part in str(ports).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start, end = [int(value.strip()) for value in part.split("-", 1)]
                if start > end:
                    start, end = end, start
                if end - start > 512:
                    logger.warning("python probe skip oversized port range {}-{}".format(start, end))
                    continue
                candidates = range(start, end + 1)
            else:
                candidates = [int(part)]
            for port in candidates:
                if 0 < port <= 65535:
                    values.add(port)
        except (TypeError, ValueError):
            continue
    return sorted(values)


def _expand_targets(targets, ports=None):
    expanded = []
    seen = set()
    for raw_target in targets or []:
        original = str(raw_target or "").strip()
        if not original:
            continue
        if "://" in original:
            key = (original, original)
            if key not in seen:
                expanded.append(key)
                seen.add(key)
            continue
        target = original.rstrip("/")
        try:
            parsed = urlparse("http://" + target)
            explicit_port = parsed.port
        except ValueError:
            continue
        if explicit_port:
            target_ports = [explicit_port]
        else:
            target_ports = _parse_ports(ports)
        for port in target_ports:
            if explicit_port:
                netloc = target
            elif parsed.hostname and ":" in parsed.hostname and not target.startswith("["):
                netloc = "[{}]:{}".format(parsed.hostname, port)
            else:
                netloc = "{}:{}".format(target, port)
            schemes = ["http"] if port == 80 else ["https"] if port == 443 else ["http", "https"]
            for scheme in schemes:
                url = "{}://{}/".format(scheme, netloc)
                key = (original, url)
                if key not in seen:
                    expanded.append(key)
                    seen.add(key)
    return expanded


def uncovered_targets(targets, results):
    target_map = {str(target or "").strip().rstrip("/").lower(): target for target in targets}
    host_map = {}
    for target in targets:
        value = str(target or "").strip()
        try:
            host = urlparse(value if "://" in value else "http://" + value).hostname
        except (TypeError, ValueError):
            host = ""
        if host:
            host_map.setdefault(str(host).lower(), set()).add(target)
    observed = set()
    for item in results or []:
        raw_input = str(item.get("input") or "").strip().rstrip("/").lower()
        if raw_input in target_map:
            observed.add(target_map[raw_input])
            continue
        values = [item.get("host"), item.get("host_ip"), item.get("ip")]
        try:
            values.append(urlparse(str(item.get("url") or "")).hostname)
        except (TypeError, ValueError):
            pass
        for value in values:
            observed.update(host_map.get(str(value or "").strip().lower(), set()))
    return [target for target in targets if target not in observed]


def _timeout_pair(value):
    if isinstance(value, (tuple, list)) and value:
        connect = float(value[0])
        read = float(value[1] if len(value) > 1 else value[0])
    else:
        connect = read = float(value)
    return max(connect, 0.1), max(read, 0.1)


def _host_ips(hostname):
    if not hostname:
        return []
    try:
        ipaddress.ip_address(hostname)
        return [hostname]
    except ValueError:
        pass
    try:
        return list(utils.get_ip(hostname, log_flag=False) or [])
    except Exception:
        return []


def _header_hash(response):
    try:
        raw_headers = utils.get_headers(response)
    except Exception:
        raw_headers = "\n".join("{}: {}".format(key, value) for key, value in response.headers.items())
    return hashlib.sha256(raw_headers.encode("utf-8", errors="replace")).hexdigest()


def _fetch_one(original, url, timeout, max_body_bytes):
    current_url = url
    original_host = str(urlparse(url).hostname or "").lower()
    response = None
    try:
        last_location = ""
        for _hop in range(6):
            response = utils.http_req(
                current_url,
                timeout=_timeout_pair(timeout),
                allow_redirects=False,
                max_body_bytes=max_body_bytes,
            )
            location = str(response.headers.get("Location") or "")
            if location:
                last_location = location
            next_url = resolve_redirect_location(location, current_url)
            if (
                response.status_code in _REDIRECT_STATUSES and next_url and
                str(urlparse(next_url).hostname or "").lower() == original_host and
                next_url != current_url and _hop < 5
            ):
                response.close()
                response = None
                current_url = next_url
                continue
            break

        body = response.content or b""
        truncated = bool(getattr(response, "_xuanlan_truncated", False))
        headers = {
            str(key).lower().replace("-", "_"): str(value)
            for key, value in response.headers.items()
        }
        try:
            declared_length = int(response.headers.get("Content-Length", ""))
        except (TypeError, ValueError):
            declared_length = -1
        content_length = declared_length if truncated and declared_length >= 0 else len(body)
        hostname = original_host
        ips = _host_ips(hostname)
        cnames = []
        if hostname:
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                try:
                    cnames = list(utils.get_cname(hostname, log_flag=False) or [])
                except Exception:
                    cnames = []
        cdn_name = ""
        try:
            cdn_name = utils.get_cdn_name_by_cname_strict(cnames) if cnames else ""
        except Exception:
            cdn_name = ""
        if not cdn_name and ips:
            try:
                cdn_name = utils.get_cdn_name_by_ip(ips[0]) or ""
            except Exception:
                cdn_name = ""
        hashes = {
            "body_sha256": "" if truncated else hashlib.sha256(body).hexdigest(),
            "header_sha256": _header_hash(response),
        }
        item = {
            "input": original,
            "url": current_url,
            "final_url": current_url,
            "host": hostname,
            "status_code": int(response.status_code),
            "title": utils.get_title(body) if body else "",
            "header": headers,
            "response_header": dict(headers),
            "headers": dict(headers),
            "webserver": str(response.headers.get("Server") or ""),
            "content_length": int(content_length),
            "body_length": len(body),
            "content_type": str(response.headers.get("Content-Type") or ""),
            "location": last_location,
            "hashes": hashes,
            "host_ip": ips[0] if ips else "",
            "ip": ips[0] if ips else "",
            "a": ips,
            "cname": cnames,
            "cdn": bool(cdn_name),
            "cdn_name": cdn_name,
            "tech": [],
            "technologies": [],
            "favicon": None,
        }
        response.close()
        response = None
        return item
    finally:
        if response is not None:
            response.close()


def python_probe_targets(targets, ports=None, threads=8, timeout=8, max_body_bytes=None):
    expanded = _expand_targets(targets, ports=ports)
    if not expanded:
        return []
    if max_body_bytes is None:
        max_body_bytes = max(int(getattr(Config, "PYTHON_HTTP_PROBE_MAX_BODY_BYTES", 2 * 1024 * 1024)), 1024)
    worker_count = max(1, min(int(threads or 1), 64, len(expanded)))

    def run(item):
        original, url = item
        try:
            return _fetch_one(original, url, timeout, max_body_bytes)
        except (RequestException, ValueError, OSError) as exc:
            logger.debug("python probe target failed url:{} error:{}".format(url, exc))
            return None

    results = []
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        for item in executor.map(run, expanded):
            if item:
                results.append(item)
    return results
