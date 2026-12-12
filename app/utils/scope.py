import ipaddress
from urllib.parse import urlsplit


def _normalize_domain(value):
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        parsed = urlsplit(text if "://" in text else "//" + text)
        host = parsed.hostname or ""
    except ValueError:
        return ""
    host = host.strip().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    try:
        return host.encode("idna").decode("ascii") if host else ""
    except UnicodeError:
        return ""


def _parse_ip(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def _target_host(target):
    raw = str(target or "").strip()
    direct_ip = _parse_ip(raw)
    if direct_ip is not None:
        return direct_ip.compressed
    return _normalize_domain(raw)


def _matches_scope(host, scope):
    scope_text = str(scope or "").strip()
    if not scope_text or not host:
        return False
    if "/" in scope_text and "://" not in scope_text:
        try:
            network = ipaddress.ip_network(scope_text, strict=False)
            address = ipaddress.ip_address(host)
            return address.version == network.version and address in network
        except ValueError:
            return False

    scope_host = _normalize_domain(scope_text)
    scope_ip = _parse_ip(scope_host)
    if scope_ip is not None:
        target_ip = _parse_ip(host)
        return target_ip == scope_ip
    return host == scope_host or host.endswith("." + scope_host)


def target_in_scope(target, scopes, black_scopes=None):
    host = _target_host(target)
    if not host:
        return False
    if any(_matches_scope(host, item) for item in black_scopes or []):
        return False
    return any(_matches_scope(host, item) for item in scopes or [])
