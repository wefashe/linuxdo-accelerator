'''DoH (RFC 8484) 二进制查询 + HTTPS RR (RFC 9460) 解析。

只做协议层：构造查询、解析响应、从 HTTPS RR 取出 ech(SvcParamKey=5) 的
原始 ECHConfigList 字节。多端点回退与缓存由 config.py 负责。
'''

from __future__ import annotations

import ipaddress
import struct
import urllib.error
import urllib.request
from dataclasses import dataclass, field

DNS_MESSAGE = 'application/dns-message'
TIMEOUT = 15.0

TYPE_A = 1
TYPE_AAAA = 28
TYPE_HTTPS = 65

# HTTPS/SVCB SvcParamKey（RFC 9460 §14.3.2）
SVC_ALPN = 1
SVC_IPV4HINT = 4
SVC_ECH = 5
SVC_IPV6HINT = 6


@dataclass
class HttpsRecord:
    '''一条 HTTPS RR 的解析结果。'''

    priority: int
    target: str
    alpn: list[str] = field(default_factory=list)
    ipv4hint: list[str] = field(default_factory=list)
    ipv6hint: list[str] = field(default_factory=list)
    ech: bytes | None = None


def build_query(name: str, qtype: int = TYPE_HTTPS) -> bytes:
    '''构造一条 RD=1 的单问题 DNS 查询报文。'''
    header = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(p)]) + p.encode() for p in name.rstrip('.').split('.')) + b'\x00'
    return header + qname + struct.pack('>HH', qtype, 1)


def _skip_name(buf: bytes, i: int) -> int:
    '''跳过（可能被压缩的）域名，返回其后的偏移。'''
    while i < len(buf):
        n = buf[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:  # 压缩指针，两字节
            return i + 2
        i += 1 + n
    raise ValueError('域名越界')


def _read_name(rdata: bytes, i: int) -> tuple[str, int]:
    labels = []
    while rdata[i] != 0:
        n = rdata[i]
        labels.append(rdata[i + 1 : i + 1 + n].decode('ascii', 'replace'))
        i += 1 + n
    return '.'.join(labels), i + 1


def parse_records(buf: bytes) -> list[tuple[int, bytes]]:
    '''解析响应报文，返回 [(rtype, rdata), ...]，忽略问题区与压缩细节。'''
    if len(buf) < 12:
        raise ValueError('DNS 响应过短')
    rcode = buf[3] & 0x0F
    if rcode != 0:
        raise ValueError(f'DNS 返回 rcode={rcode}')
    qdcount, ancount = struct.unpack('>HH', buf[4:8])
    i = 12
    for _ in range(qdcount):
        i = _skip_name(buf, i) + 4
    out = []
    for _ in range(ancount):
        i = _skip_name(buf, i)
        if i + 10 > len(buf):
            raise ValueError('DNS 应答区越界')
        rtype, _rclass, _ttl, rdlen = struct.unpack('>HHIH', buf[i : i + 10])
        i += 10
        if i + rdlen > len(buf):
            raise ValueError(f'DNS rdata 越界 (rtype={rtype}, rdlen={rdlen})')
        out.append((rtype, buf[i : i + rdlen]))
        i += rdlen
    return out


def parse_https(rdata: bytes) -> HttpsRecord:
    '''解析 HTTPS RR 的 rdata。'''
    priority = struct.unpack('>H', rdata[:2])[0]
    target, i = _read_name(rdata, 2)
    rec = HttpsRecord(priority=priority, target=target)
    while i + 4 <= len(rdata):
        key, ln = struct.unpack('>HH', rdata[i : i + 4])
        if i + 4 + ln > len(rdata):
            break  # 损坏的 SvcParam，放弃后续解析
        val = rdata[i + 4 : i + 4 + ln]
        i += 4 + ln
        if key == SVC_ALPN:
            rec.alpn, j = [], 0
            while j < len(val):
                n = val[j]
                rec.alpn.append(val[j + 1 : j + 1 + n].decode('ascii', 'replace'))
                j += 1 + n
        elif key == SVC_IPV4HINT:
            rec.ipv4hint = [str(ipaddress.IPv4Address(val[k : k + 4])) for k in range(0, len(val), 4)]
        elif key == SVC_IPV6HINT:
            rec.ipv6hint = [str(ipaddress.IPv6Address(val[k : k + 16])) for k in range(0, len(val), 16)]
        elif key == SVC_ECH:
            # 空值表示「本域不使用 ECH」，RFC 9460 §7.5
            rec.ech = val or None
    return rec


def query(endpoint: str, name: str, qtype: int = TYPE_HTTPS) -> bytes:
    '''向单个 DoH 端点发起一次二进制查询，返回原始响应报文。'''
    req = urllib.request.Request(
        endpoint,
        data=build_query(name, qtype),
        headers={'Content-Type': DNS_MESSAGE, 'Accept': DNS_MESSAGE},
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read()


def query_first(name: str, endpoints: list[str], qtype: int = TYPE_HTTPS) -> tuple[bytes, str]:
    '''按顺序尝试多个 DoH 端点，返回 (响应报文, 成功端点)。全部失败则抛出最后一个异常。'''
    errors = []
    for ep in endpoints:
        try:
            return query(ep, name, qtype), ep
        except (urllib.error.URLError, OSError, ValueError) as e:
            errors.append(f'{ep}: {type(e).__name__}: {e}')
    raise RuntimeError('所有 DoH 端点均失败 ->\n  ' + '\n  '.join(errors))


def https_record(name: str, endpoints: list[str]) -> HttpsRecord | None:
    '''查询某域的 HTTPS RR 并解析；无记录返回 None。'''
    buf, _ep = query_first(name, endpoints, TYPE_HTTPS)
    for rtype, rdata in parse_records(buf):
        if rtype == TYPE_HTTPS:
            return parse_https(rdata)
    return None


def addresses(name: str, endpoints: list[str], qtype: int = TYPE_A) -> list[str]:
    '''查询 A/AAAA 记录。'''
    buf, _ep = query_first(name, endpoints, qtype)
    size = 4 if qtype == TYPE_A else 16
    cls = ipaddress.IPv4Address if qtype == TYPE_A else ipaddress.IPv6Address
    return [str(cls(rdata[:size])) for rtype, rdata in parse_records(buf) if rtype == qtype]
