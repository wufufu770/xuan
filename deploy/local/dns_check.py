"""直连公共 DNS 解析器查询 A 记录，验证是否被网关 fake-ip 劫持。

用法：python3 dns_check.py [domain]
"""
import socket
import struct


def dns_query(server, name, timeout=5):
    """发送一次 UDP DNS A 查询，返回原始应答报文或 None。"""
    tid = 0x1234
    header = struct.pack('>HHHHHH', tid, 0x0100, 1, 0, 0, 0)
    qname = b''.join(
        bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\x00'
    question = qname + struct.pack('>HH', 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (server, 53))
        data, _ = sock.recvfrom(512)
        return data
    except Exception:
        return None
    finally:
        sock.close()


def parse_answers(data):
    """从应答报文解析 A/CNAME 记录，便于肉眼判断真假 IP。"""
    if not data:
        return None
    idx = 12
    while data[idx] != 0:
        idx += data[idx] + 1
    idx += 5
    out = []
    for _ in range(struct.unpack('>H', data[6:8])[0]):
        if data[idx] & 0xC0 == 0xC0:
            idx += 2
        else:
            while data[idx] != 0:
                idx += data[idx] + 1
            idx += 1
        rtype = struct.unpack('>H', data[idx:idx + 2])[0]
        rdlen = struct.unpack('>H', data[idx + 8:idx + 10])[0]
        rdata = data[idx + 10:idx + 10 + rdlen]
        if rtype == 1 and rdlen == 4:
            out.append('.'.join(str(b) for b in rdata))
        elif rtype == 5:
            out.append('CNAME')
        idx += 10 + rdlen
    return out


if __name__ == '__main__':
    import sys

    domain = sys.argv[1] if len(sys.argv) > 1 else 'www.example.com'
    for ns in ['223.5.5.5', '119.29.29.29', '114.114.114.114', '8.8.8.8']:
        result = parse_answers(dns_query(ns, domain))
        print(ns, '->', result, flush=True)
