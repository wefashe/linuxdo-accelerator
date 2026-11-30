'''本地 TLS 终结代理 —— 浏览器以为自己在直连 linux.do，实际连的是本程序。

════════════════════════════════════════════════════════════════════
【完整链路】
════════════════════════════════════════════════════════════════════

  浏览器
    │  ① 通过 hosts 把 linux.do 指向 127.211.73.84
    │  ② 发起 TLS 握手，本程序用「本地 CA 签发的不 linux.do 证书」回应
    │     浏览器看到证书可信，以为自己在直连 linux.do
    ↓
  本代理（proxy.py）
    │  ③ 用本地 CA 解密，拿到明文 HTTP 请求（能读到 Host 和完整路径）
    │  ⑤ 把它交给 transport.py 重新加密发出去
    ↓
  Cloudflare（解开 ECH，还原出真实域名，回源）

════════════════════════════════════════════════════════════════════
【最关键的一个问题：为什么非要解密再加密？直接转发不行吗？】
════════════════════════════════════════════════════════════════════

技术上可以直接做四层转发（只拷贝 TCP 字节流），但那样**过不了验证**。

linux.do 挂在 Cloudflare 后面，CF 会弹一个人机验证（Turnstile）。
而这个验证需要：
  - 执行 JavaScript
  - 跑 WebGL / Canvas 看看你是不是真浏览器
  - 生成一个 cf_clearance cookie

我们一个脚本做不到这些，但**用户的真浏览器可以**。
所以思路是：让真浏览器去完成验证，我们只负责把它的请求加密送出去。

而要让浏览器完成验证，我们就必须能读到它的**明文请求**，
才能知道它要访问哪个路径、带什么 cookie。
而要拿到明文，就只能在本地把 TLS 终结掉。

这就是「本地 CA + hosts 接管」这套方案的根本原因。

════════════════════════════════════════════════════════════════════
【顺序很重要：必须先在本地终结，才能重新加密】
════════════════════════════════════════════════════════════════════
解密 → 看清请求 → 重新加密（带 ECH）→ 发给 CF
中间任何一步缺失都会失败：
  - 不终结 TLS ⇒ 读不到路径，无法转发
  - 不重新加密 ⇒ 直接发就是明文 SNI，被墙 RST
'''

from __future__ import annotations

import logging
import os
import socket
import ssl
import threading
import time

import ca, config, instance, transport

log = logging.getLogger(__name__)

# 必须持引用，否则 ctypes 回调被 GC 回收后，系统持有的函数指针会变成野指针。
# 用列表保留全部注册过的回调：重复注册时旧的仍会被系统调用。
_ctrl_handler_refs: list = []

CTRL_C = 0
CTRL_BREAK = 1
CTRL_CLOSE = 2
CTRL_LOGOFF = 5
CTRL_SHUTDOWN = 6


def register_ctrl_handler(on_event) -> bool:
    '''注册 Windows 控制台控制事件（Ctrl+C / 关窗口 / 注销 / 关机）。

    为什么不用 try/except KeyboardInterrupt：实测在「内层 except 里 continue」
    的位置收到 Ctrl+C 时，KeyboardInterrupt 会绕过外层 except 直接冲到顶层，
    于是一边打印 traceback 一边不还原 hosts。改用系统原生事件处理才可靠，
    且能覆盖「点窗口 X」这条 Python 根本拿不到 KeyboardInterrupt 的路径。

    on_event 返回 True 表示已处理（阻止系统默认的强杀行为）。
    '''
    if os.name != 'nt':
        return False
    try:
        import ctypes

        callback_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def _dispatch(event: int) -> int:
            try:
                return 1 if on_event(event) else 0
            except Exception as e:  # 回调里绝不能把异常抛回 C 代码
                log.error('控制台事件处理出错: %s', e)
                return 1

        handler = callback_type(_dispatch)
        if not ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True):
            return False
        _ctrl_handler_refs.append(handler)  # 防止被 GC
        return True
    except (AttributeError, OSError, ValueError) as e:
        log.debug('注册控制台事件失败: %s', e)
        return False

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
# 大块读：浏览器上传请求体（如 Turnstile 的 35KB POST）时少跑几轮
RECV_SIZE = 64 * 1024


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
        chunk = sock.recv(RECV_SIZE)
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
                more = sock.recv(RECV_SIZE)
                if not more:
                    return b''.join(chunks), b''
                buf += more
            line, _, buf = buf.partition(b'\r\n')
            try:
                size = int(line.split(b';')[0], 16)
            except ValueError:
                break
            if size == 0:
                # chunked 结束块后面还可能跟 trailer 头，必须以空行结束。
                # 不吃完的话，残留会污染 keep-alive 上的下一个请求。
                while True:
                    while b'\r\n' not in buf:
                        more = sock.recv(RECV_SIZE)
                        if not more:
                            return b''.join(chunks), b''
                        buf += more
                    line, _, buf = buf.partition(b'\r\n')
                    if not line:  # 空行 = trailer 结束
                        return b''.join(chunks), buf
            while len(buf) < size + 2:
                more = sock.recv(RECV_SIZE)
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


def _short(text: str, width: int = 30) -> str:
    '''把长路径截到固定宽度，让控制台日志能对齐成列。'''
    return text if len(text) <= width else text[: width - 3] + '...'


def _human_size(n: int) -> str:
    '''字节数转人类可读。'''
    if n < 1024:
        return f'{n} B'
    if n < 1024 * 1024:
        return f'{n / 1024:.1f} KB'
    return f'{n / (1024 * 1024):.1f} MB'


def handle(conn: socket.socket, ctx: ssl.SSLContext, cfg: config.Config, provider: config.EchProvider) -> None:
    '''处理一个浏览器连接（在自己的线程里跑）。

    流程：
      1. 用本地 CA 的证书做 TLS 握手（浏览器会校验通过）
      2. 循环读请求（HTTP/1.1 keep-alive，一条连接可发多个请求）
      3. 每个请求交给 transport 重新加密发往 CF
      4. 把响应原样回给浏览器

    为什么要 try/finally 把 tls.close() 包起来？
    因为无论中间出现什么异常，都必须关掉连接，否则句柄会泄漏。

    ★ 注意最后一个 except Exception：这是兵底。
    请求线程里任何未预料异常如果直接抛出去，Python 会把整个 traceback
    喷到用户的控制台上——用户看到一堆看不懂的报错只会以为程序坏了。
    所以这里只写一行日志（详情进文件），让体验干净一点。
    '''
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
    log.debug('客户端已连接 %s:%s', peer[0], peer[1])
    tls.settimeout(cfg.read_timeout)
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
            log.debug('→ %s %s Host=%s ECH=%s', req.method, req.target, host, src)
            if ech_bytes is None:
                # 拿不到 ECH 配置就只能发明文 SNI，一定会被墙 RST。
                # 与其让用户看到一个莫名的 502，不如直接说明原因。
                log.error('[ERR] %-4s %-30s 无法取得 ECH 配置：%s', req.method, _short(req.target), src)
                _error(tls, 502, 'Bad Gateway', f'无法取得 {host} 的 ECH 配置：{src}')
                break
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
                elapsed = time.time() - t0
                # 控制台一行说完；IP/ECH 这类细节只进文件
                log.log(
                    logging.WARNING if resp.status >= 500 else logging.INFO,
                    '[%d] %-4s %-30s %7.2fs %10s',
                    resp.status,
                    req.method,
                    _short(req.target),
                    elapsed,
                    _human_size(len(resp.body)),
                )
                log.debug('    ↑ IP=%s ECH=%s 原始字节=%d Host=%s', ip, '是' if acc else '否', len(resp.body), host)
            except (RuntimeError, OSError, ssl.SSLError) as e:
                log.error('[ERR] %-4s %-30s %s: %s', req.method, _short(req.target), type(e).__name__, e)
                _error(tls, 502, 'Bad Gateway', f'{type(e).__name__}: {e}')
                break
            if not req.keep_alive:
                break
    except (ConnectionError, ValueError, OSError) as e:
        log.debug('连接结束 %s:%s: %s', peer[0], peer[1], e)
    except Exception as e:
        # 兵底：请求线程里任何未预料异常都不应该把 traceback 喷到用户面前，
        # 控制台一行，完整堆栈只进文件
        log.error('处理请求时出现意外错误：%s', e)
        log.debug('意外错误详情', exc_info=True)
    finally:
        try:
            tls.close()
        except OSError:
            pass


def _warm(cfg: config.Config, provider: config.EchProvider) -> None:
    '''启动后预先解析并握手，早于用户打开页面完成。'''
    for host in cfg.proxy_domains[:2]:
        try:
            raw, _src = provider.get(host)
            transport.warm(host, cfg, raw)
        except Exception as e:
            log.warning('预热 %s 失败，将在实际请求时重试：%s', host, e)
            log.debug('预热失败详情', exc_info=True)


def serve(cfg: config.Config, provider: config.EchProvider, cert_dir, on_ready=None) -> None:
    '''启动并阻塞运行本地代理（主线程就在这里循环）。
    步骤：
      1. 准备好证书（本地 CA + 服务器证书 + 完整链文件）
      2. 绑定并监听 127.211.73.84:443
      3. 后台预热上游连接（省掉用户第一个请求的 1~2 秒）
      4. 循环 accept，每个连接开一个线程

    几个容易被忽略的细节：

    ① 为什么要写 fullchain（叶子证书 + 根证书拼在一起）？
      Windows 的证书校验（Schannel）要求服务器把中间证书一并发下来，
      否则浏览器会报「证书链不完整」。虽然我们这里是自签的单层链，
      把根一起发过去最保险。

    ② 为什么 accept 要设 0.5 秒超时？
      Windows 没有 Linux 的 EINTR 机制，阻塞中的 accept() **不会被 Ctrl+C 打断**。
      不设超时的话，用户按 Ctrl+C 根本没反应，进程会一直卡在那儿。

    ③ 为什么用 SetConsoleCtrlHandler 而不是捕获 KeyboardInterrupt？
      同上。而且用户点“关闭窗口”时，Python 根本拿不到 KeyboardInterrupt，
      只能靠捕获系统事件（CTRL_CLOSE_EVENT），否则进程被强杀、hosts 残留。
    '''
    # 兜底单实例约束：命令行 `main.py start` 走的是这里，
    # 不经过 toggle.start，所以也得挡住第二个实例。
    # 对同进程重复调用是幂等的（见 instance.acquire 的说明）。
    if not instance.acquire():
        raise RuntimeError('已有另一个「LinuxDo加速器」实例在运行，请先关闭它')

    cert_path, key_path = ca.ensure_server_cert(cert_dir, cfg.proxy_domains, cfg.listen_host)
    ca_path, _ = ca.ensure_ca(cert_dir)
    # 客户端（尤其 Schannel）需要完整链：叶子 + 签发它的根 CA
    chain_path = cert_dir / 'linuxdo-accelerator-fullchain.crt'
    chain_path.write_bytes(cert_path.read_bytes() + ca_path.read_bytes())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(chain_path), keyfile=str(key_path))
    ctx.set_alpn_protocols(['http/1.1'])

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cfg.listen_host, cfg.listen_port))
    srv.listen(128)
    # Windows 没有 EINTR：阻塞中的 accept() 不会被 Ctrl+C 打断，
    # 主线程会永远卡在这一行，信号投递不进来。靠超时让循环定期
    # 回到字节码层，Ctrl+C 才能在 0.5 秒内生效。
    srv.settimeout(0.5)
    log.debug('使用证书 %s', chain_path)
    log.info('接管域名：%s', ', '.join(cfg.proxy_domains))
    log.info('正在监听：%s:%s', cfg.listen_host, cfg.listen_port)
    if on_ready:
        on_ready(f'{cfg.listen_host}:{cfg.listen_port}')

    # 后台预热：把 DoH 解析 + ECH 握手提前做掉，用户打开页面时省掉首屏 1~2 秒
    threading.Thread(target=_warm, args=(cfg, provider), name='warmup', daemon=True).start()

    stopping = threading.Event()

    def _on_ctrl(event: int) -> bool:
        if event in (CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN):
            log.info('收到停止信号（事件 %d），正在退出…', event)
            stopping.set()
            try:
                srv.close()  # 打断 accept，让主线程走 finally 完成还原
            except OSError:
                pass
            return True
        return False

    if not register_ctrl_handler(_on_ctrl):
        log.debug('未能注册控制台事件，退回 KeyboardInterrupt 兼容路径')

    try:
        while not stopping.is_set():
            try:
                conn, _addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn, ctx, cfg, provider), daemon=True).start()
    except KeyboardInterrupt:
        log.info('收到 Ctrl+C，停止代理')
    finally:
        srv.close()
