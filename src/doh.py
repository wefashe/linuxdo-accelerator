'''DNS 查询模块 —— 用 DoH 拿到域名的真实 IP 和 ECH 配置。

════════════════════════════════════════════════════════════════════
【先说背景：为什么不能直接用系统 DNS？】
════════════════════════════════════════════════════════════════════

你平时打开网页时，电脑会先问 DNS 服务器："linux.do 的 IP 是多少？"
这个提问和回答**默认是明文的**。运营商（或任何中间人）看得一清二楚，
而且可以偷偷把答案改掉——返回一个假 IP。

本项目要解决的正是这个问题：`linux.do` 被污染，系统 DNS 会返回假地址。
所以要绕过系统 DNS，自己加密地去问。

【DoH（DNS over HTTPS）是什么？】

把 DNS 的问答内容塞进一个 HTTPS 请求里发出去。
因为 HTTPS 本身是加密的，中间人就看不到、也改不了内容。
这里用的是 RFC 8484 规定的二进制格式：
  - 请求体：一段二进制 DNS 报文，Content-Type 是 application/dns-message
  - 响应体：同样是二进制 DNS 报文
注意：不是常见的 JSON 格式 API（那个叫 DoH-JSON，是另一套非标准做法）。

【HTTPS RR 是什么？为什么需要它？】

DNS 除了能查 IP（A 记录），还能查一种叫 HTTPS 的记录（类型号 65，RFC 9460）。
它里面可以携带很多"怎么连我"的提示，其中最关键的一项是 **ech**——
也就是 ECH 的公钥配置（ECHConfigList）。

打个比方：
  - A 记录告诉你「门牌号」（IP）
  - HTTPS RR 告诉你「暗号本」（ECH 配置，即加密 ClientHello 用的公钥）

本模块只做最底层的协议活儿：
  1. 拼出一个 DNS 查询报文（build_query）
  2. 把返回的报文拆开，取出想要的部分（parse_records / parse_https）
「问哪个服务器」「失败了怎么办」「结果缓存多久」这些策略放在 config.py。
'''

from __future__ import annotations

import http.client
import ipaddress
import logging
import queue
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

# DoH 规定请求/响应都用这个 MIME 类型，表示「内容是二进制 DNS 报文」。
DNS_MESSAGE = 'application/dns-message'

# 单次查询的超时（秒）。
# ★ 4s 的依据：唯一可用权威端点正常时 1s 内返回；配合 query() 里
#   「超时后换新连接重试一次」，最坏 8s，而不是旧实现的「一次超时就放弃」。
# 再长会让用户干等，再短会在网络抖动时误判。
TIMEOUT = 4.0

# ── DNS 记录类型编号 ────────────────────────────────────────────────
# 这些数字是 DNS 协议里写死的，来自 IANA 的分配表。
TYPE_A = 1      # A 记录：IPv4 地址
TYPE_AAAA = 28  # AAAA 记录：IPv6 地址
TYPE_HTTPS = 65 # HTTPS 记录：附带连接参数（ALPN、IP 提示、ECH 等）

# 日志里把 qtype 显示成 A / AAAA / HTTPS，比裸数字好认。
_QTYPE_NAME = {TYPE_A: 'A', TYPE_AAAA: 'AAAA', TYPE_HTTPS: 'HTTPS'}

# ── HTTPS 记录内部的"参数键"编号（RFC 9460 §14.3.2）────────────────
# HTTPS 记录的值是一串「键 = 值」的组合，键用数字表示：
SVC_ALPN = 1      # 支持的协议（h2 / http1.1）
SVC_IPV4HINT = 4  # 提示几个 IPv4 地址，省一次 DNS 查询
SVC_ECH = 5       # ★ 本项目的核心：ECH 公钥配置
SVC_IPV6HINT = 6  # 提示几个 IPv6 地址


@dataclass
class HttpsRecord:
    '''一条 HTTPS 记录的解析结果，只保留我们关心的字段。

    没解析的字段（如端口、ipv6 提示的具体用法）本项目用不到，就不存了。
    '''

    priority: int                              # 优先级，多记录时选数字最小的
    target: str                                # 目标域名，通常就是自己
    alpn: list[str] = field(default_factory=list)      # 例如 ['h2', 'http/1.1']
    ipv4hint: list[str] = field(default_factory=list)  # 提示的 IPv4 地址
    ipv6hint: list[str] = field(default_factory=list)  # 提示的 IPv6 地址
    ech: bytes | None = None                   # ★ ECHConfigList 原始字节，None 表示该域不用 ECH


def build_query(name: str, qtype: int = TYPE_HTTPS) -> bytes:
    '''拼一条 DNS 查询报文。

    报文结构（按字节顺序）：
      ┌──────────────┬─────────────┬──────────────────────────┐
      │ 头部 12 字节 │ 问题区      │ 答案区（查询时为空）     │
      └──────────────┴─────────────┴──────────────────────────┘

    头部 6 个字段，每个 2 字节，共 12 字节：
      ID(2) | 标志位(2) | 问题数(2) | 答案数(2) | 权威数(2) | 附加数(2)

    这里填：
      ID     = 0x1234  随便选的编号，用来匹配请求和响应（我们一发一收，不需要严格校验）
      标志位 = 0x0100  二进制 0000 0001 0000 0000
                       最左位是 QR（0=查询,1=响应），这里是 0
                       低 4 位是 RCODE（返回码，查询时填 0）
                       0x0100 里那个 '1' 是 RD 位 = 1，表示「请递归查询」
                       （让 DNS 服务器帮我们一路问到最终答案）
      问题数 = 1       我们只问一个问题
      其余   = 0

    问题区 = 域名 + 查询类型(2字节) + 查询类(2字节)
      域名用「长度前缀」格式：www.example.com 写成
        03 'www'  07 'example'  03 'com'  00
        即每段前面一个字节说明这段有多长，最后用 0 表示结束
      查询类固定填 1，表示 Internet（IN）。
    '''
    # '>HHHHHH' 里的 '>' 表示大端序（网络字节序），H 表示无符号 2 字节整数。
    header = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)

    # 把 "linux.do" 变成 b'\x05linux\x02do\x00'
    #   name.rstrip('.')    去掉可能存在的结尾点（"linux.do." 和 "linux.do" 等价）
    #   .split('.')         按点拆成 ['linux', 'do']
    #   bytes([len(p)]) + p.encode()  每段加上长度前缀
    #   最后 + b'\x00'      补一个 0 表示域名结束
    qname = b''.join(bytes([len(p)]) + p.encode() for p in name.rstrip('.').split('.')) + b'\x00'

    # 查询类型 + 查询类（1 = IN，Internet）
    return header + qname + struct.pack('>HH', qtype, 1)


def _skip_name(buf: bytes, i: int) -> int:
    '''跳过报文里的一个域名，返回它后面那个字节的位置。

    为什么需要"跳过"而不是"读取"？
    因为解析响应时，我们只关心答案区（rdata），但答案区前面有域名要跨过去。
    而这些域名可能是"压缩"过的——DNS 为了省空间，会把重复出现的域名
    用 2 字节的指针代替，指向前面出现过的位置。

    压缩指针长这样：最高两位是 11（即 0xC0），后 14 位是偏移量。
    所以只要看到某个字节 & 0xC0 == 0xC0，就知道这是指针，占 2 字节。

    参数：
      buf = 整个 DNS 报文
      i   = 从哪个位置开始跳
    返回：
      域名结束后的下一个位置
    '''
    while i < len(buf):
        n = buf[i]
        if n == 0:
            # 遇到 0 表示域名结束，返回它后面的位置
            return i + 1
        if n & 0xC0 == 0xC0:
            # 高两位都是 1 → 压缩指针，占 2 字节（这一段到此结束）
            return i + 2
        # 普通的一段：n 是这段的长度，跳过「长度字节 + 内容」继续看下一段
        i += 1 + n
    raise ValueError('域名越界')


def _read_name(rdata: bytes, i: int) -> tuple[str, int]:
    '''从记录数据里读出一个域名。

    和上面 _skip_name 的区别：这里要真的把域名拼出来（返回字符串），
    而不只是跳过。

    为什么这里不允许压缩指针？
    因为 RFC 9460 规定：HTTPS 记录内部的 target 域名**禁止使用压缩**。
    遵守这条能避免我们解析时被畸形的压缩指针带偏（甚至死循环）。
    如果对方违规发了压缩指针，我们选择报错而不是硬猜。

    返回：(域名, 读完后的位置)
    '''
    labels: list[str] = []
    while True:
        if i >= len(rdata):
            raise ValueError('HTTPS RR 的 target 域名越界')
        n = rdata[i]
        if n == 0:
            # 域名结束
            return '.'.join(labels), i + 1
        if n & 0xC0 == 0xC0:
            raise ValueError('HTTPS RR 的 target 不应使用压缩指针')
        if i + 1 + n > len(rdata):
            raise ValueError('HTTPS RR 的 target 标签越界')
        # 取这一段的内容并转成文本
        labels.append(rdata[i + 1 : i + 1 + n].decode('ascii', 'replace'))
        i += 1 + n


def parse_records(buf: bytes) -> list[tuple[int, bytes]]:
    '''把 DNS 响应报文拆成 [(记录类型, 记录数据), ...]。

    DNS 响应报文的结构：
      ┌──────────────┬──────────────┬──────────────┬──────────────┐
      │ 头部 12 字节 │ 问题区       │ 答案区       │ 权威/附加区  │
      └──────────────┴──────────────┴──────────────┴──────────────┘
                                      ↑ 我们只要这里

    每条答案记录的格式：
      域名 + 类型(2) + 类(2) + TTL(4) + 数据长度(2) + 数据(变长)

    我们不去严格校验域名，也不需要 TTL，所以直接跳过域名，
    读后面的类型和数据长度，就能精确切出每条记录的数据部分。
    '''
    if len(buf) < 12:
        raise ValueError('DNS 响应过短')

    # 头部的 RCODE 放在第 4 个字节的低 4 位（高 4 位属于标志位）。
    # RCODE = 0 表示成功；3 表示域名不存在；2 表示服务器故障，等等。
    rcode = buf[3] & 0x0F
    if rcode != 0:
        raise ValueError(f'DNS 返回 rcode={rcode}')

    # 头部第 4~7 字节是「问题数(2) + 答案数(2)」
    qdcount, ancount = struct.unpack('>HH', buf[4:8])

    # 跳过头部
    i = 12

    # 跳过问题区：每个问题是「域名 + 类型(2) + 类(2)」
    for _ in range(qdcount):
        i = _skip_name(buf, i) + 4

    # 逐条解析答案区
    out = []
    for _ in range(ancount):
        i = _skip_name(buf, i)
        # 一条记录的固定部分是 10 字节：类型(2)+类(2)+TTL(4)+数据长度(2)
        if i + 10 > len(buf):
            raise ValueError('DNS 应答区越界')
        rtype, _rclass, _ttl, rdlen = struct.unpack('>HHIH', buf[i : i + 10])
        i += 10
        # 数据部分按 rdlen 精确截取；越界说明报文损坏
        if i + rdlen > len(buf):
            raise ValueError(f'DNS rdata 越界 (rtype={rtype}, rdlen={rdlen})')
        out.append((rtype, buf[i : i + rdlen]))
        i += rdlen
    return out


def parse_https(rdata: bytes) -> HttpsRecord:
    '''解析一条 HTTPS 记录的数据部分。

    数据部分的格式（RFC 9460）：
      ┌────────────┬────────────┬──────────────────────────────┐
      │ 优先级(2)  │ 目标域名   │ 参数1 | 参数2 | 参数3 | ...  │
      └────────────┴────────────┴──────────────────────────────┘

    每个参数都是「键(2) + 长度(2) + 值(变长)」的形式。
    参数必须按键从小到大排序，但我们这里不依赖顺序，来一个处理一个。

    我们只挑三个参数看：
      键 1 → alpn       支持的协议
      键 5 → ech        ★ ECH 配置（本项目真正需要的）
      键 4/6 → IPv4/IPv6 提示
    其它键（端口、IPv4 能力等）直接跳过。
    '''
    if len(rdata) < 3:
        raise ValueError('HTTPS RR rdata 过短')

    # 前 2 字节是优先级（多记录时用，我们通常只有一条）
    priority = struct.unpack('>H', rdata[:2])[0]
    # 接着是目标域名
    target, i = _read_name(rdata, 2)
    rec = HttpsRecord(priority=priority, target=target)

    # 循环读取「键 + 长度 + 值」，直到数据读完
    while i + 4 <= len(rdata):
        key, ln = struct.unpack('>HH', rdata[i : i + 4])
        # 长度声称超过剩余数据 = 报文损坏，不再继续（宁可少解析也不要越界读）
        if i + 4 + ln > len(rdata):
            break
        val = rdata[i + 4 : i + 4 + ln]
        i += 4 + ln

        if key == SVC_ALPN:
            # alpn 的值是「多个协议的列表」，每个也用长度前缀：
            #   02 'h2'  08 'http/1.1'
            rec.alpn, j = [], 0
            while j < len(val):
                n = val[j]
                if j + 1 + n > len(val):
                    break
                rec.alpn.append(val[j + 1 : j + 1 + n].decode('ascii', 'replace'))
                j += 1 + n

        elif key == SVC_IPV4HINT:
            # 值是连续的 4 字节 IPv4 地址，每 4 字节一个。
            # ★ 用 len(val) - 3 作上界：尾部不足 4 字节时直接丢掉，
            #   否则 IPv4Address(短 bytes) 会抛错，把整条 HTTPS RR 解析弄挂
            #   （同文件 addresses() 也做了同样的长度过滤）。
            rec.ipv4hint = [
                str(ipaddress.IPv4Address(val[k : k + 4]))
                for k in range(0, len(val) - 3, 4)
            ]

        elif key == SVC_IPV6HINT:
            # 值是连续的 16 字节 IPv6 地址，每 16 字节一个（同上，容错尾部残片）
            rec.ipv6hint = [
                str(ipaddress.IPv6Address(val[k : k + 16]))
                for k in range(0, len(val) - 15, 16)
            ]

        elif key == SVC_ECH:
            # ★ 这就是我们要的东西：ECHConfigList 的原始字节。
            # 注意 RFC 9460 §7.5 规定：**值为空**表示「本域名明确不使用 ECH」。
            # 所以 val 为空时要返回 None，而不是空 bytes —— 两者的含义不同。
            rec.ech = val or None

    return rec


# ── DoH 连接池 ────────────────────────────────────────────────
# urllib 每次查询都重新握手；这里按 endpoint 复用 HTTPSConnection。
# HTTP/1.1 一条连接同一时刻只能跑一个请求，所以每个 endpoint 配一把锁
# 串行化。DoH 结果是缓存的，查询本身低频，串行不会成为瓶颈。
#
# 为什么直接用 http.client 而不用 requests：
#   - 只需 POST 一段 bytes + 读回一段 bytes，用不到 requests 的其他特性；
#   - requests 默认不复用连接（要再用 Session），还会多一层依赖。
# 安全提醒：http.client.HTTPSConnection 从 Python 3.4.3 起**默认校验**
# 服务器证书，这里没有、也不应该传任何“关掉校验”的参数。
_CONNS_PER_ENDPOINT = 4
_conn_pools: dict[str, queue.Queue] = {}
_conn_pools_lock = threading.Lock()


def _endpoint_pool(endpoint: str) -> queue.Queue:
    '''取某个端点的空闲连接队列（不存在就创建）。'''
    with _conn_pools_lock:
        pool = _conn_pools.get(endpoint)
        if pool is None:
            pool = queue.Queue()
            _conn_pools[endpoint] = pool
        return pool


def _get_conn(endpoint: str) -> http.client.HTTPSConnection:
    '''取一条该端点的连接：池里有空闲的就复用，否则新建。

    延迟到第一次用时才建：导入模块时不该开网络连接。
    '''
    pool = _endpoint_pool(endpoint)
    try:
        return pool.get_nowait()
    except queue.Empty:
        pass
    parts = urlsplit(endpoint)
    host = parts.hostname
    if not host:
        # 配置写错（少了 host）时立即报错，不要等到握手才炸
        raise ValueError(f'非法的 DoH 端点: {endpoint!r}')
    return http.client.HTTPSConnection(host, parts.port or 443, timeout=TIMEOUT)


def _put_conn(endpoint: str, conn: http.client.HTTPSConnection) -> None:
    '''归还一条健康连接；超过每端点上限就直接关掉，避免无限堆积。'''
    pool = _endpoint_pool(endpoint)
    if pool.qsize() >= _CONNS_PER_ENDPOINT:
        try:
            conn.close()
        except OSError:
            pass
        return
    pool.put(conn)


def _drop_conn(endpoint: str, conn: http.client.HTTPSConnection | None = None) -> None:
    '''丢弃连接（出错后调用，下次会重连）。

    传 conn 时只丢这一条；不传时清空整个端点池。
    '''
    if conn is not None:
        try:
            conn.close()
        except OSError:
            pass
        return
    pool = _endpoint_pool(endpoint)
    while True:
        try:
            stale = pool.get_nowait()
        except queue.Empty:
            return
        try:
            stale.close()
        except OSError:
            pass


def _post_once(conn: http.client.HTTPSConnection, endpoint: str, body: bytes) -> bytes:
    '''在给定连接上发一次 DoH 请求，返回响应体。'''
    parts = urlsplit(endpoint)
    path = parts.path or '/'
    if parts.query:
        path = f'{path}?{parts.query}'
    conn.request(
        'POST',
        path,
        body=body,
        # 两个头都必须是 dns-message：Content-Type 告诉服务器“我发的是 DNS 报文”，
        # Accept 告诉它“我也只要 DNS 报文”（否则可能回 HTML 错误页）。
        headers={'Content-Type': DNS_MESSAGE, 'Accept': DNS_MESSAGE},
    )
    resp = conn.getresponse()
    # 先读干净再判状态码：不读的话响应体会留在连接里，
    # 影响这条长连接的下一次复用。
    data = resp.read()
    if resp.status != 200:
        raise RuntimeError(f'DoH 返回 HTTP {resp.status}')
    return data


# 重试前的短暂退避（秒）。
# ★ 端点主动断开（RemoteDisconnected / 限流）时，立即重连很可能撞上同一个限制；
#   退避 0.2s 让端点有机会恢复，同时不会明显拖慢用户（总预算只多 0.2s）。
_RETRY_BACKOFF = 0.2


def query(endpoint: str, name: str, qtype: int = TYPE_HTTPS) -> bytes:
    '''向**一个** DoH 服务器发一次查询，返回原始响应字节。

    这一层只负责"发出去、收回来"，不判断内容对不对。
    失败时抛异常，由 `https_record` / `addresses` 决定是否换下一个端点。

    ★ 连接按 endpoint 复用（之前用 urllib，每次查询都重新 TLS 握手，
      实测占掉查询耗时的一大半）。空闲连接可能已被服务端关掉；
      超时也换新连接重试一次（共 2 次），因为实测端点会「单次卡住、第二次就通」。
    '''
    body = build_query(name, qtype)
    last: Exception | None = None
    for attempt in range(2):
        conn = _get_conn(endpoint)
        try:
            data = _post_once(conn, endpoint, body)
        except TimeoutError as e:
            # ★ 超时也重试一次（换新连接）：实测该端点会出现「单次卡住无响应、
            #   第二次就通」的情况。总预算 2×TIMEOUT+退避，比「一次超时即放弃、
            #   随后整条链路当成无 ECH、明文 SNI 被 RST」便宜得多。
            last = e
            _drop_conn(endpoint, conn)
            log.debug(
                '[doh] %s 查询 %s(%s) 超时（第 %d/2 次），换连接重试',
                endpoint, name, _QTYPE_NAME.get(qtype, qtype), attempt + 1,
            )
        except (http.client.HTTPException, OSError) as e:
            # 连接类错误（空闲连接被服务端关掉/限流断开等）：丢弃后重试一次
            last = e
            _drop_conn(endpoint, conn)
            # ★ 这条日志很重要：重试后若成功，上层完全看不到
            #   “首次连接其实失败过”，排查「时快时慢」时就是靠它。
            log.debug(
                '[doh] %s 查询 %s(%s) 连接错误（%s），丢连接重试',
                endpoint, name, _QTYPE_NAME.get(qtype, qtype), type(e).__name__,
            )
        else:
            # 成功：连接健康，归还池里供后续查询复用
            _put_conn(endpoint, conn)
            return data
        # 走到这里说明本次失败、准备换新连接重试；先短暂退避，
        # 避免立即重连撞上端点的同一个限制。
        if attempt == 0:
            time.sleep(_RETRY_BACKOFF)
    if last is not None:
        log.debug(
            '[doh] %s 查询 %s(%s) 两次均失败: %s: %s',
            endpoint, name, _QTYPE_NAME.get(qtype, qtype),
            type(last).__name__, last,
        )
        raise last
    raise RuntimeError('DoH 查询失败')

def https_record(name: str, endpoints: list[str]) -> HttpsRecord | None:
    '''查询某个域名的 HTTPS 记录并解析。**没有**这条记录时返回 None。

    ★ 查询失败抛异常，不再吞成 None（2026-12-06）：
      旧实现把超时 / HTTP 错误都 return None，上层 EchProvider 就会把
      「DoH 暂时不可用」误判成「该域名确认不用 ECH」，写进否定缓存，
      随后的所有请求都走明文 SNI 被 RST——锁屏后 DoH 抖一下就能瘫十分钟。

    ★ 按序尝试 endpoints：任一成功即返回，全部失败抛最后一个异常。
      仍然不并发：并发会让污染端点先返回，而 ECH 必须来自权威端点
      （实测 doh.pub / alidns 对 linux.do 返回 157.240.3.50 等污染地址）。
    '''
    if not endpoints:
        return None
    last: Exception | None = None
    for ep in endpoints:
        try:
            buf = query(ep, name, TYPE_HTTPS)
        except (OSError, ValueError, RuntimeError, http.client.HTTPException) as e:
            last = e
            log.debug('[doh] HTTPS 记录 %s 经 %s 查询失败（%s）', name, ep, type(e).__name__)
            continue
        try:
            records = parse_records(buf)
        except ValueError as e:
            # 报文损坏 → 换下一个端点，而不是直接判「无记录」
            last = e
            log.debug('[doh] HTTPS 记录 %s 经 %s 解析失败（%s）', name, ep, type(e).__name__)
            continue
        for rtype, rdata in records:
            if rtype == TYPE_HTTPS:
                try:
                    return parse_https(rdata)
                except ValueError as e:
                    last = e
                    log.debug(
                        '[doh] HTTPS 记录 %s 经 %s 的 rdata 解析失败（%s）',
                        name, ep, type(e).__name__,
                    )
                    break
        else:
            # 查询成功但确实没有 HTTPS 记录：这才是「该域名不用 ECH」
            return None
    if last is not None:
        raise last
    return None


def addresses(
    name: str,
    endpoints: list[str],
    qtype: int = TYPE_A,
    want: int = 3,
    total_timeout: float = 5.0,
    multi: bool = False,
) -> list[str]:
    '''查询域名的 IPv4（A）或 IPv6（AAAA）地址。

    ★ multi=False（默认）：**按序**尝试端点，第一个成功即返回（不并发）。
      用于 linux.do / idcflare.com 这类“目前已经很好”的域名：
      实测多端点**合并**会引入国内 DoH 返回的污染 IP（如 104.244.46.5、128.242.245.43），
      虽然测速能排到最后，但没必要冒这个风险。按序回退只在前面端点
      失败时才用到后面的，不会把不同端点的结果混在一起。

    ★ multi=True：并发查所有端点并合并去重。只给 GitHub 用：
      github.com 的 DNS 只返回 1 条 A 记录，而不同 DoH 服务给的 IP 还不一样
      （实测 oaifree 给 140.82.x（慢），doh.pub 给 20.x（快））。
      只问一个端点等于只有 1 个候选，它一旦不通就只能干等连接超时。

    want：拿到这么多个不同 IP 就提前返回（仅 multi=True 有意义）。

    只接受长度正确的记录（IPv4 必须 4 字节，IPv6 必须 16 字节），
    长度不对的多半是畸形/伪造数据，直接忽略比硬转更安全。
    '''
    size = 4 if qtype == TYPE_A else 16
    cls = ipaddress.IPv4Address if qtype == TYPE_A else ipaddress.IPv6Address

    def harvest(buf: bytes) -> list[str]:
        out = []
        for rtype, rdata in parse_records(buf):
            if rtype == qtype and len(rdata) == size:
                out.append(str(cls(rdata[:size])))
        return out

    if not multi:
        # ★ 按序尝试：仍然绝不把不同端点的结果合并——后者会引入
        #   国内 DoH 对 linux.do 的污染 IP（157.240.3.50 / 31.13.85.169），
        #   用它建 TLS 会直接 RST。这里只在前面的端点失败时才用后面的。
        last: Exception | None = None
        for ep in endpoints:
            try:
                return harvest(query(ep, name, qtype))
            except (OSError, ValueError, RuntimeError, http.client.HTTPException) as e:
                last = e
                log.debug(
                    '[doh] A 记录 %s 经 %s 查询失败（%s）', name, ep, type(e).__name__,
                )
        if last is not None:
            raise last
        return []

    seen: list[str] = []
    errors: list[str] = []
    if not endpoints:
        return seen

    pool = ThreadPoolExecutor(max_workers=min(8, len(endpoints)))
    futures = {pool.submit(query, ep, name, qtype): ep for ep in endpoints}
    try:
        for fut in as_completed(futures, timeout=total_timeout):
            ep = futures[fut]
            try:
                ips = harvest(fut.result())
            except (OSError, ValueError, RuntimeError, http.client.HTTPException) as e:
                # 单个端点坏掉不该拖垮整体：记下来继续等其他端点
                errors.append(f'{ep}: {type(e).__name__}: {e}')
                # ★ 单独记一条：上层只在「全部端点都失败」时报错，
                #   部分失败完全静默。排查「为什么某端点没贡献候选」靠它。
                log.debug(
                    '[doh] 端点 %s 查询 %s(%s) 失败（%s），继续等其他端点',
                    ep, name, _QTYPE_NAME.get(qtype, qtype), type(e).__name__,
                )
                continue
            for ip in ips:
                if ip not in seen:
                    seen.append(ip)
            if len(seen) >= want:
                break
    except FutureTimeout:
        # 总超时到了：已收集到的够用就够用，剩下的不等了
        log.debug('[doh] 多端点查询超时（已有 %d 个候选）', len(seen))
    finally:
        for f in futures:
            f.cancel()
        # wait=False：不要让已经跑起来的慢查询把调用方卡住
        pool.shutdown(wait=False)

    if seen:
        return seen
    if errors:
        raise RuntimeError('所有 DoH 端点解析失败 ->\n  ' + '\n  '.join(errors))
    return []
