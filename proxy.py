'''本地 TLS 终结代理。

链路：浏览器 --(hosts 指向本地, 信任本地 CA)--> 本代理 --(ECH 加密外层)--> Cloudflare

之所以必须由本代理终结 TLS 而不能直接抓取：linux.do 挂在 Cloudflare 后面，
裸 HTTP 客户端会撞上 JS 挑战（cf-mitigated: challenge）。真实浏览器有完整指纹
和 JS 执行能力，能过盾；我们只负责把它的请求加密后送出去。
'''

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time

import ca, config, transport

log = logging.getLogger(__name__)

# 逐跳头，不能透传
HOP_BY_HOP = {
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailers',
    'transfer-encoding',
    'upgrade',
}

MAX_HEADER = 64 * 1024


class Request:
    def __init__(self, method: str, target: str, version: str, headers: list[tuple[str, str]], body: bytes) -> None:
        self.method = method
        self.target = target
        self.version = version
        self.headers = headers
        self.body = body

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None

    @property
    def host(self) -> str:
        h = self.header('host') or ''
        return h.split(':')[0].strip().lower()

    @property
    def keep_alive(self) -> bool:
        conn = (self.header('connection') or '').lower()
        if self.version.upper() == 'HTTP/1.0':
            return 'keep-alive' in conn
        return 'close' not in conn


def _read_headers(sock: ssl.SSLSocket, buf: bytes) -> tuple[list[str], bytes]:
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            raise ConnectionError('客户端提前关闭')
        buf += chunk
        if len(buf) > MAX_HEADER:
            raise ValueError('请求头过大')
    head, _, rest = buf.partition(b'\r\n\r\n')
    return head.decode('latin-1').split('\r\n'), rest


def _read_body(sock: ssl.SSLSocket, rest: bytes, headers: list[tuple[str, str]]) -> tuple[bytes, bytes]:
    low = {k.lower(): v for k, v in headers}
    if (low.get('transfer-encoding') or '').lower() == 'chunked':
        chunks, buf = [], rest
        while True:
            while b'\r\n' not in buf:
                more = sock.recv(8192)
                if not more:
                    return b''.join(chunks), b''
                buf += more
            line, _, buf = buf.partition(b'\r\n')
            try:
                size = int(line.split(b';')[0], 16)
            except ValueError:
                break
            if size == 0:
                return b''.join(chunks), buf
            while len(buf) < size + 2:
                more = sock.recv(8192)
                if not more:
                    break
                buf += more
            chunks.append(buf[:size])
            buf = buf[size + 2 :]
    cl = low.get('content-length')
    if cl and cl.isdigit():
        need = int(cl)
        buf = rest
        while len(buf) < need:
            more = sock.recv(8192)
            if not more:
                break
            buf += more
        return buf[:need], buf[need:]
    return b'', rest


def read_request(sock: ssl.SSLSocket, buf: bytes = b'') -> tuple[Request | None, bytes]:
    '''读一个请求；连接关闭返回 (None, 残余)。'''
    lines, rest = _read_headers(sock, buf)
    if not lines or not lines[0]:
        return None, rest
    parts = lines[0].split(' ')
    if len(parts) < 2:
        raise ValueError(f'非法请求行: {lines[0]!r}')
    method, target, version = parts[0], parts[1], parts[2] if len(parts) > 2 else 'HTTP/1.1'
    headers = []
    for line in lines[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            headers.append((k.strip(), v.strip()))
    body, rest = _read_body(sock, rest, headers)
    return Request(method, target, version, headers, body), rest


def _respond(sock: ssl.SSLSocket, status: int, reason: str, headers: list[tuple[str, str]], body: bytes) -> None:
    out = [f'HTTP/1.1 {status} {reason}']
    for k, v in headers:
        if k.lower() in HOP_BY_HOP or k.lower() == 'content-length':
            continue
        out.append(f'{k}: {v}')
    out.append(f'Content-Length: {len(body)}')
    head = '\r\n'.join(out) + '\r\n\r\n'
    # HTTP 头理论上是 latin-1；上游若发非 latin-1 字符（如中文 Location），
    # 用 replace 保底，避免 UnicodeEncodeError 把整条连接干断
    sock.sendall(head.encode('latin-1', errors='replace') + body)


def _error(sock: ssl.SSLSocket, status: int, reason: str, msg: str) -> None:
    body = f'{status} {reason}\n\n{msg}\n'.encode()
    _respond(sock, status, reason, [('Content-Type', 'text/plain; charset=utf-8')], body)


def handle(conn: socket.socket, ctx: ssl.SSLContext, cfg: config.Config, provider: config.EchProvider) -> None:
    try:
        peer = conn.getpeername()
    except OSError:
        peer = ('?', 0)
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except (ssl.SSLError, OSError) as e:
        log.warning('TLS 握手失败（客户端 %s:%s）: %s', peer[0], peer[1], e)
        conn.close()
        return
    log.info('客户端 %s:%s 已连接', peer[0], peer[1])
    tls.settimeout(30)
    buf = b''
    try:
        while True:
            req, buf = read_request(tls, buf)
            if req is None:
                break
            host = req.host
            if not host or not cfg.matches(host):
                log.warning('域名 %s 不在接管列表 %s，返回 421', host or '(空)', cfg.proxy_domains)
                _error(tls, 421, 'Misdirected Request', f'本代理只接管: {", ".join(cfg.proxy_domains)}')
                break
            ech_bytes, src = provider.get(host)
            log.info('→ %s %s  Host=%s  ECH=%s', req.method, req.target, host, src)
            fwd = {k: v for k, v in req.headers if k.lower() not in HOP_BY_HOP and k.lower() != 'host'}
            t0 = time.time()
            try:
                resp, ip, acc = transport.request(
                    host,
                    req.target,
                    cfg,
                    ech_bytes,
                    method=req.method,
                    headers=fwd,
                    body=req.body or None,
                )
                _respond(tls, resp.status, resp.reason, resp.headers, resp.body)
                log.info(
                    '← %d %s  IP=%s ECH接受=%s 耗时=%.2fs 响应=%dB',
                    resp.status, resp.reason, ip, acc, time.time() - t0, len(resp.body),
                )
            except (RuntimeError, OSError, ssl.SSLError) as e:
                log.error('上游请求失败 %s %s: %s: %s', req.method, host, type(e).__name__, e)
                _error(tls, 502, 'Bad Gateway', f'{type(e).__name__}: {e}')
                break
            if not req.keep_alive:
                break
    except (ConnectionError, ValueError, OSError) as e:
        log.debug('连接 %s:%s 结束: %s', peer[0], peer[1], e)
    finally:
        try:
            tls.close()
        except OSError:
            pass


def serve(cfg: config.Config, provider: config.EchProvider, cert_dir, on_ready=None) -> None:
    '''阻塞运行本地代理。'''
    cert_path, key_path = ca.ensure_server_cert(cert_dir, cfg.proxy_domains, cfg.listen_host)
    ca_path, _ = ca.ensure_ca(cert_dir)
    # 客户端（尤其 Schannel）需要完整链：叶子 + 签发它的根 CA
    chain_path = cert_dir / 'linux-test-fullchain.crt'
    chain_path.write_bytes(cert_path.read_bytes() + ca_path.read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(chain_path), keyfile=str(key_path))
    ctx.set_alpn_protocols(['http/1.1'])

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cfg.listen_host, cfg.listen_port))
    srv.listen(128)
    log.info('使用证书 %s', chain_path)
    log.info('接管域名: %s', ', '.join(cfg.proxy_domains))
    log.info('监听 http(s)://%s:%s，等待浏览器请求…', cfg.listen_host, cfg.listen_port)
    if on_ready:
        on_ready(f'{cfg.listen_host}:{cfg.listen_port}')
    try:
        while True:
            conn, _addr = srv.accept()
            threading.Thread(target=handle, args=(conn, ctx, cfg, provider), daemon=True).start()
    except KeyboardInterrupt:
        log.info('收到 Ctrl+C，停止代理')
    finally:
        srv.close()
