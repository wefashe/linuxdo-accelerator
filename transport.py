'''上游传输层：用 utls(BoringSSL) 带 ECH 建 TLS，再跑 HTTP/2（回退 HTTP/1.1）。

与 Linux.do-Accelerator 的差异（刻意为之）：
原项目对所有上游连接无条件关闭证书校验（NoCertificateVerification），
这会让网络中间人在被 DPI 干预的网络里直接劫持会话。这里默认开启校验；
ECH 生效时 CF 返回的是真实域名证书，能正常通过校验。

HTTP/2 是过 Cloudflare Turnstile 人机验证的关键：真实浏览器走 h2，
Turnstile 会检测「TLS 指纹是 Chrome 但用 HTTP/1.1」这种矛盾并拒绝。
'''

from __future__ import annotations

import gzip
import http.client
import logging
import socket
import ssl
import threading
import time
import zlib
from dataclasses import dataclass, field

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import utls

import doh
from config import Config

log = logging.getLogger(__name__)

# 进程内 IP 缓存：固定同一时段的 CF 边缘节点。
# Turnstile 挑战的一串请求必须命中同一 edge（同一 ray），否则 token 被判无效；
# 而 CF DNS 是轮询的，每次解析可能返回不同顺序的 IP。
_ip_cache: dict[str, tuple[float, list[str]]] = {}
_IP_CACHE_TTL = 600  # 10 分钟


@dataclass
class UpstreamResponse:
    status: int
    reason: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b''

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None


def _base_context(cfg: Config) -> utls.SSLContext:
    ctx = utls.SSLContext()
    ctx.load_default_certs()
    ctx.set_fingerprint('chrome:stable')
    # 优先 HTTP/2（真实浏览器行为，过 Cloudflare Turnstile 必需）；回退 HTTP/1.1
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    if cfg.verify_upstream:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def resolve_ips(host: str, cfg: Config) -> list[str]:
    '''用 DoH 解析 A 记录（带进程内缓存），绕开被污染的本地 DNS。

    缓存目的：同一时段的请求连同一批 IP，避免 Turnstile 挑战串打到不同
    CF 边缘节点导致 token 失效。
    '''
    now = time.time()
    cached = _ip_cache.get(host)
    if cached and now - cached[0] < _IP_CACHE_TTL:
        log.debug('IP 缓存命中 %s -> %s', host, cached[1])
        return cached[1]
    ips = _resolve_ips_fresh(host, cfg)
    if ips:
        _ip_cache[host] = (now, ips)
    return ips


def _resolve_ips_fresh(host: str, cfg: Config) -> list[str]:
    try:
        ips = doh.addresses(host, cfg.doh_endpoints)
        if ips:
            log.debug('DoH 解析 %s -> %s', host, ips)
            return ips
    except (RuntimeError, OSError, ValueError) as e:
        log.debug('DoH 解析 %s 失败: %s', host, e)
    # 退路：系统 DNS（可能被污染，仅作最后手段）
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        ips = [str(i[4][0]) for i in infos]
        log.debug('回退系统 DNS 解析 %s -> %s', host, ips)
        return ips
    except OSError as e:
        log.debug('系统 DNS 解析 %s 也失败: %s', host, e)
        return []


def open_tls(
    host: str, cfg: Config, ech_bytes: bytes | None, port: int = 443
) -> tuple[ssl.SSLSocket, str, utls.SSLContext]:
    '''解析 -> TCP 连接 -> ECH TLS 握手。返回 (已握手 socket, 实际连接的 IP, context)。'''
    ips = resolve_ips(host, cfg)
    if not ips:
        raise RuntimeError(f'无法解析 {host} 的地址')
    ctx = _base_context(cfg)
    if ech_bytes:
        # 注意：set_ech_configs 是非变异方法，必须用返回值
        ctx = ctx.set_ech_configs(ech_bytes)

    last: Exception | None = None
    for ip in ips:
        try:
            raw = socket.create_connection((ip, port), cfg.connect_timeout)
            raw.settimeout(cfg.connect_timeout)
            tls = ctx.wrap_socket(raw, server_hostname=host)
            log.debug('握手成功 %s:%d 外层SNI=%s ALPN=%s', ip, port, host, tls.selected_alpn_protocol())
            return tls, ip, ctx
        except (ssl.SSLError, OSError) as e:
            log.debug('地址 %s 握手失败: %s: %s', ip, type(e).__name__, e)
            last = e
            continue
    raise RuntimeError(f'{host} 所有地址均握手失败: {type(last).__name__}: {last}')


def ech_effective(tls: ssl.SSLSocket, host: str) -> bool:
    '''判断 ECH 是否实际生效：证书是否签发给真实 host。

    utls 的 ech_accepted() 在本环境返回 None（不可靠）；改用证书判断——
    ECH 生效时 CF 返回真实域名（linux.do）的证书，回退时则返回外层
    public_name（cloudflare-ech.com）的证书。
    '''
    try:
        peer = tls.getpeercert()
    except (ValueError, OSError):
        return False
    if not peer:
        return False
    names = set()
    for item in peer.get('subject', ()):
        for k, v in item:
            if k == 'commonName':
                names.add(str(v).lower())
    # subjectAltName 每项是 (type, value)，如 ('DNS', 'linux.do')
    for entry in peer.get('subjectAltName', ()) or ():
        if isinstance(entry, tuple) and len(entry) == 2:
            names.add(str(entry[1]).lower())
    return host.lower() in names


def _read_until(sock: ssl.SSLSocket, sep: bytes, limit: int = 1 << 20) -> tuple[bytes, bytes]:
    buf = b''
    while sep not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            raise RuntimeError('响应头过大')
    head, _, rest = buf.partition(sep)
    return head, rest


def _read_exact(sock: ssl.SSLSocket, rest: bytes, n: int) -> bytes:
    buf = rest
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf += chunk
    return buf[:n]


def _decode_body(body: bytes, encoding: str | None) -> bytes:
    if not encoding:
        return body
    enc = encoding.lower()
    try:
        if enc == 'gzip':
            return gzip.decompress(body)
        if enc == 'deflate':
            return zlib.decompress(body)
        if enc == 'br':
            try:
                import brotli  # type: ignore[import-not-found]

                return brotli.decompress(body)
            except ImportError:
                return body
    except (OSError, zlib.error):
        return body
    return body


def _header_val(headers: list[tuple[str, str]], name: str) -> str | None:
    low = name.lower()
    for k, v in headers:
        if k.lower() == low:
            return v
    return None


def _request_h1(
    tls: ssl.SSLSocket,
    ctx: utls.SSLContext,
    url_host: str,
    path: str,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
) -> UpstreamResponse:
    '''HTTP/1.1 请求路径（回退用）。'''
    try:
        fp_headers = ctx.http_header_for_fingerprint()
    except (AttributeError, OSError):
        fp_headers = {}
    hdrs: dict[str, str] = {k: v for k, v in fp_headers.items() if k.lower() not in ('host', 'content-length', 'connection', 'accept-encoding')}
    hdrs.update({'Host': url_host, 'Connection': 'close', 'Accept-Encoding': 'identity'})
    if headers:
        for k, v in headers.items():
            if k.lower() in ('host', 'connection', 'accept-encoding'):
                continue
            hdrs[k] = v
    if body is not None:
        hdrs['Content-Length'] = str(len(body))
    raw = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in hdrs.items()) + '\r\n'
    tls.sendall(raw.encode('latin-1') + (body or b''))

    head, rest = _read_until(tls, b'\r\n\r\n')
    lines = head.decode('latin-1').split('\r\n')
    if not lines or len(lines[0].split(' ', 2)) < 2:
        raise RuntimeError(f'非法响应行: {lines[:1]}')
    parts = lines[0].split(' ', 2)
    status = int(parts[1])
    reason = parts[2] if len(parts) > 2 else ''
    resp_headers = []
    for line in lines[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            resp_headers.append((k.strip(), v.strip()))
    resp = UpstreamResponse(status=status, reason=reason, headers=resp_headers)

    te = resp.header('Transfer-Encoding')
    if te and 'chunked' in te.lower():
        chunks, buf = [], rest
        while True:
            while b'\r\n' not in buf:
                more = tls.recv(65536)
                if not more:
                    break
                buf += more
            line, _, buf = buf.partition(b'\r\n')
            try:
                size = int(line.split(b';')[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            data = _read_exact(tls, buf, size + 2)
            chunks.append(data[:size])
            buf = data[size + 2 :]
        raw_body = b''.join(chunks)
    else:
        cl = resp.header('Content-Length')
        if cl and cl.isdigit():
            raw_body = _read_exact(tls, rest, int(cl))
        else:
            buf = rest
            while True:
                more = tls.recv(65536)
                if not more:
                    break
                buf += more
            raw_body = buf
    decoded = _decode_body(raw_body, resp.header('Content-Encoding'))
    resp.body = decoded
    if decoded is not raw_body:
        resp.headers = [(k, v) for k, v in resp.headers if k.lower() != 'content-encoding']
    return resp


class _PooledConn:
    '''一个可复用的 HTTP/2 连接。'''

    def __init__(self, host: str, tls: ssl.SSLSocket, ip: str, ctx: utls.SSLContext, conn: h2.connection.H2Connection, ech_ok: bool) -> None:
        self.host = host
        self.tls = tls
        self.ip = ip
        self.ctx = ctx
        self.conn = conn
        self.ech_ok = ech_ok
        self.last_used = time.time()

    def close(self) -> None:
        try:
            self.tls.close()
        except OSError:
            pass


class _H2Pool:
    '''HTTP/2 连接池：同一 host 复用连接，省去每次 TLS+ECH 握手。

    采用「每连接单请求」：空闲连接进池，取出服务一个请求后归还，
    天然避免多路复用并发读写的复杂问题；空闲超时自动关闭。
    '''

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._idle: dict[str, list[_PooledConn]] = {}
        self._lock = threading.Lock()

    def _new(self, host: str, ech_bytes: bytes | None) -> _PooledConn:
        tls, ip, ctx = open_tls(host, self.cfg, ech_bytes)
        ech_ok = ech_effective(tls, host)
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8')
        )
        conn.initiate_connection()
        tls.sendall(conn.data_to_send())
        log.debug('新建 HTTP/2 连接 %s (%s)', host, ip)
        return _PooledConn(host, tls, ip, ctx, conn, ech_ok)

    def acquire(self, host: str, ech_bytes: bytes | None) -> _PooledConn:
        now = time.time()
        with self._lock:
            idle = self._idle.get(host)
            while idle:
                pc = idle.pop()
                if now - pc.last_used < 60:
                    return pc
                pc.close()  # 空闲超时，关闭
        return self._new(host, ech_bytes)

    def release(self, pc: _PooledConn) -> None:
        pc.last_used = time.time()
        with self._lock:
            self._idle.setdefault(pc.host, []).append(pc)


_pool: _H2Pool | None = None


def _request_h2(
    conn: h2.connection.H2Connection,
    tls: ssl.SSLSocket,
    ctx: utls.SSLContext,
    url_host: str,
    path: str,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
) -> UpstreamResponse:
    '''HTTP/2 请求路径（真实浏览器行为，过 Turnstile 必需）。conn 由调用者传入。'''
    try:
        fp_headers = ctx.http_header_for_fingerprint()
    except (AttributeError, OSError):
        fp_headers = {}
    skip = ('host', 'content-length', 'connection', 'accept-encoding', 'transfer-encoding')
    hdrs = {k.lower(): v for k, v in fp_headers.items() if k.lower() not in skip}
    hdrs['accept-encoding'] = 'identity'  # 要明文，避免 br/gzip 解码失败
    if headers:
        for k, v in headers.items():
            kl = k.lower()
            if kl in skip:
                continue
            hdrs[kl] = v
    if body is not None:
        hdrs['content-length'] = str(len(body))

    pseudo = [
        (':method', method),
        (':scheme', 'https'),
        (':authority', url_host),
        (':path', path),
    ]
    all_headers = pseudo + list(hdrs.items())

    stream_id = conn.get_next_available_stream_id()
    if body:
        conn.send_headers(stream_id, all_headers, end_stream=False)
        # HTTP/2 单帧上限 16384 字节，大 body 必须分片发送
        max_frame = conn.max_outbound_frame_size
        for i in range(0, len(body), max_frame):
            conn.send_data(stream_id, body[i : i + max_frame], end_stream=(i + max_frame >= len(body)))
    else:
        conn.send_headers(stream_id, all_headers, end_stream=True)
    tls.sendall(conn.data_to_send())

    status = 0
    resp_headers: list[tuple[str, str]] = []
    resp_body = b''
    stream_ended = False
    while not stream_ended:
        data = tls.recv(65535)
        if not data:
            break
        events = conn.receive_data(data)
        for event in events:
            if isinstance(event, h2.events.ResponseReceived):
                for name, value in event.headers:
                    nm = name.decode('latin-1') if isinstance(name, bytes) else str(name)
                    val = value.decode('latin-1') if isinstance(value, bytes) else str(value)
                    if nm == ':status':
                        status = int(val)
                    else:
                        resp_headers.append((nm, val))
            elif isinstance(event, h2.events.DataReceived):
                resp_body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded):
                stream_ended = True
            elif isinstance(event, h2.events.StreamReset):
                raise RuntimeError(f'HTTP/2 stream 被重置: {event.error_code}')
        tls.sendall(conn.data_to_send())

    if not status:
        raise RuntimeError('HTTP/2 未收到响应')
    decoded = _decode_body(resp_body, _header_val(resp_headers, 'content-encoding'))
    if decoded is not resp_body:
        resp_headers = [(k, v) for k, v in resp_headers if k.lower() != 'content-encoding']
    return UpstreamResponse(status=status, reason=http.client.responses.get(status, ''), headers=resp_headers, body=decoded)


def _request_oneshot(
    url_host: str,
    path: str,
    cfg: Config,
    ech_bytes: bytes | None,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
    port: int,
) -> tuple[UpstreamResponse, str, bool]:
    '''一次性连接（非默认端口或非 h2 回退用）。'''
    tls, ip, ctx = open_tls(url_host, cfg, ech_bytes, port)
    accepted = ech_effective(tls, url_host)
    try:
        alpn = tls.selected_alpn_protocol()
        if alpn == 'h2':
            conn = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8')
            )
            conn.initiate_connection()
            tls.sendall(conn.data_to_send())
            resp = _request_h2(conn, tls, ctx, url_host, path, method, headers, body)
        else:
            resp = _request_h1(tls, ctx, url_host, path, method, headers, body)
        return resp, ip, accepted
    finally:
        try:
            tls.close()
        except OSError:
            pass


def request(
    url_host: str,
    path: str,
    cfg: Config,
    ech_bytes: bytes | None,
    method: str = 'GET',
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    port: int = 443,
) -> tuple[UpstreamResponse, str, bool]:
    '''发请求：h2 走连接池（复用 TLS+ECH 握手），否则一次性连接。返回 (响应, IP, ECH 是否生效)。'''
    global _pool
    if _pool is None:
        _pool = _H2Pool(cfg)

    if port != 443:
        return _request_oneshot(url_host, path, cfg, ech_bytes, method, headers, body, port)

    last_err: Exception | None = None
    for _ in range(2):  # 连接可能失效，重试一次
        try:
            pc = _pool.acquire(url_host, ech_bytes)
        except RuntimeError:
            raise  # 建连失败，重试无意义
        try:
            resp = _request_h2(pc.conn, pc.tls, pc.ctx, url_host, path, method, headers, body)
        except (OSError, ssl.SSLError, h2.exceptions.H2Error) as e:
            pc.close()
            last_err = e
            continue
        _pool.release(pc)
        return resp, pc.ip, pc.ech_ok
    raise RuntimeError(f'{url_host} 请求失败（重试后仍失败）: {type(last_err).__name__}: {last_err}')
