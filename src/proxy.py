'''本地 TLS 终结代理 —— 浏览器以为自己在直连目标站点，实际连的是本程序。

【注意】下面的链路图以 linux.do 为例（ECH 加密）。但本代理是**通用转发层**，
实际有**三种**处理方式：
  ① linux.do：ECH 加密隧道（伪装 SNI）
  ② GitHub 系：真实 IP + 明文 SNI 直连（只被 DNS 污染，SNI 未封）
  ③ raw.githubusercontent.com：URL 重写到 jsDelivr 镜像
判断逻辑在 _fetch_upstream()，能加速哪些站点见 README「能加速哪些站点」一节。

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
import queue
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import h2.config
import h2.connection
import h2.events
import h2.exceptions

import ca
import config
import instance
import transport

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
            except Exception as e:  # noqa: BLE001  回调里绝不能把异常抛回 C 代码
                log.debug('[proxy] 控制台事件处理出错: %s', e)
                return 1

        handler = callback_type(_dispatch)
        if not ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, True):
            return False
        _ctrl_handler_refs.append(handler)  # 防止被 GC
        return True
    except (AttributeError, OSError, ValueError) as e:
        log.debug('[proxy] 注册控制台事件失败: %s', e)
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
# h1 请求体上限。与 h2 那边的 MAX_H2_BODY 对齐：正常请求远小于它，
# 但不能让一个不发 chunk 结束块的客户端把内存吃光。
MAX_H1_BODY = 16 * 1024 * 1024


class Request:
    '''一条已解密的客户端 HTTP 请求（方法/路径/头/body 都是明文）。'''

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
        '''这条连接能否继续复用。

        两个版本的**默认值相反**（很容易踩）：
          HTTP/1.1 默认保持，只有显式 Connection: close 才关；
          HTTP/1.0 默认关闭，必须显式 Connection: keep-alive 才保持。
        '''
        conn = (self.header('connection') or '').lower()
        if self.version.upper() == 'HTTP/1.0':
            return 'keep-alive' in conn
        return 'close' not in conn


def _read_headers(sock: ssl.SSLSocket, buf: bytes) -> tuple[list[str], bytes]:
    '''读到 \r\n\r\n 为止，返回 (头部各行, 剩余字节)。

    头部用 latin-1 解码：HTTP 头是**字节语义**，latin-1 把 0-255 一一
    映射成字符，不会因为某个字节不是合法 UTF-8 而整条连接报错。
    MAX_HEADER 是硬上限：没有它，客户端可以无限发头把内存吃光。
    '''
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
        chunks, buf, received = [], rest, 0
        while True:
            while b'\r\n' not in buf:
                more = sock.recv(RECV_SIZE)
                if not more:
                    raise ConnectionError('chunked 请求体被截断')
                buf += more
                if len(buf) > MAX_HEADER:
                    raise ValueError('chunk 长度行过长')
            line, _, buf = buf.partition(b'\r\n')
            try:
                size = int(line.split(b';')[0], 16)
            except ValueError:
                # ★ 不能 break：静默丢字节会让 keep-alive 上的下一个请求错位
                raise ValueError(f'非法的 chunk 长度: {line!r}') from None
            if size < 0:
                # int(b'-5', 16) 是合法的，但负 chunk 会让缓冲区倒着切
                raise ValueError(f'非法的 chunk 长度: {line!r}')
            if size == 0:
                # chunked 结束块后面还可能跟 trailer 头，必须以空行结束。
                # 不吃完的话，残留会污染 keep-alive 上的下一个请求。
                while True:
                    while b'\r\n' not in buf:
                        more = sock.recv(RECV_SIZE)
                        if not more:
                            raise ConnectionError('chunked trailer 被截断')
                        buf += more
                        if len(buf) > MAX_HEADER:
                            raise ValueError('chunked trailer 行过长')
                    line, _, buf = buf.partition(b'\r\n')
                    if not line:  # 空行 = trailer 结束
                        return b''.join(chunks), buf
            received += size
            if received > MAX_H1_BODY:
                raise ValueError(f'请求体超过上限 {MAX_H1_BODY} 字节')
            while len(buf) < size + 2:
                more = sock.recv(RECV_SIZE)
                if not more:
                    raise ConnectionError('chunked 请求体被截断')
                buf += more
            chunks.append(buf[:size])
            buf = buf[size + 2 :]

    cl = low.get('content-length')
    need = 0
    if cl:
        # 不要用 isdigit() 判断：'²'.isdigit() 是 True，但 int('²') 会抛。
        try:
            need = int(cl)
        except ValueError:
            # ★ 不能当 0 处理：那样 body 会留在 rest 里，被当成下一个
            #   keep-alive 请求的开头（请求错位）。直接拒绝这条连接。
            raise ValueError(f'非法的 Content-Length: {cl!r}') from None
    if need < 0:
        # 负数同样会让 rest 里的 body 漏到下一个请求
        raise ValueError(f'非法的 Content-Length: {cl!r}')
    if need > MAX_H1_BODY:
        raise ValueError(f'请求体超过上限 {MAX_H1_BODY} 字节')
    if need > 0:
        buf = rest
        while len(buf) < need:
            more = sock.recv(RECV_SIZE)
            if not more:
                # ★ 不能返回短 body：上游会收到被截断的内容，
                #   而且是一个“看起来成功”的请求
                raise ConnectionError('请求体被截断')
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
        # 跳过两类头：
        #   逐跳头（Connection / Keep-Alive / Transfer-Encoding 等）只对
        #   “当前这一跳”有效，传给下一条连接会造成语义错乱；
        #   Content-Length 由本函数按实际 body 重算（body 可能已被改写）。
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


def _short_error(e: Exception) -> str:
    '''把异常压缩成用户能看懂的一句话；完整原因仍在 DEBUG 日志里。

    ★ 控制台是给用户看的，**绝不能**出现下面两类东西：
      ① 类名：RuntimeError / OSError / TimeoutError
      ② 实现术语：候选、会话、握手、轮次、探测
      它们对用户没有任何意义，只会把错误信息堆成两三行墙。
      完整异常链一律走 log.debug('错误详情: ...')，只进文件。
    '''
    msg = str(e)
    if '无法解析' in msg or 'DNS' in msg:
        return '域名解析失败'
    if isinstance(e, TimeoutError) or '超时' in msg:
        return '连接超时'
    if (
        isinstance(e, ConnectionError)
        or 'ConnectionReset' in msg
        or '上游连接已断开' in msg
    ):
        return '连接被中断'
    # 选 IP / 建会话失败的全部形态（代理内部术语，用户不需要知道）
    if (
        '所有候选均失败' in msg
        or '候选均未' in msg
        or '未建立可用会话' in msg
        or '均未能建立' in msg
        or '均失败' in msg
    ):
        return '暂时无法连接'
    # ★ 必须放在 OSError 之前：ssl.SSLError 本身是 OSError 的子类，
    #   否则它会先被下面的「网络错误」抢走。
    if isinstance(e, ssl.SSLError) or '握手' in msg or 'TLS' in msg or 'SSL' in msg:
        return '安全连接失败'
    if isinstance(e, OSError):
        return '网络错误'
    # ★ 兜底也不带类名：宁可少说，不可泄露实现细节
    return '连接失败'


def _rewrite_mirror(
    host: str, path: str, cfg: config.Config, index: int = 0
) -> tuple[str, str]:
    '''把 raw.githubusercontent.com 改写到 jsDelivr 镜像。

    ★ 这条路径现在是**兜底**，不是唯一手段：_fetch_upstream 会先直连
      GitHub（私有仓库的带 token 链接只有直连才能验证），直连失败或
      返回 3xx/5xx 时才落到这里。见 _fetch_upstream 的【转发顺序】。

    【为什么仍需要它】
    实测 raw 的 4 个 Fastly IP 里通常只有 1~2 个可达，且吞吐只有
    约 90KB/s；镜像入口能把这两个指标拉回可用水平（约 443KB/s）。
    所以直连失败后需要一条更快的退路。

    【怎么重写】
    jsDelivr 代理了 GitHub 仓库文件，路径能互相转换：
      raw:  /<用户>/<仓库>/<分支>/<路径>
      jsD:  /gh/<用户>/<仓库>@<分支>/<路径>
    而 jsDelivr 的几个入口能直连（实测 200）。

    【已知局限】
    分支名如果含斜杠（如 feature/xxx），这里会解析错——因为 raw 的 URL
    本身就有歧义，无法区分「分支的一部分」和「文件路径」。
    绝大多数情况分支是 main/master/v1.0 这类无斜杠的名字，不受影响。
    '''
    if host != 'raw.githubusercontent.com' or not cfg.raw_mirrors:
        return host, path

    # 拆出 用户/仓库/分支/剩余路径（最多拆 4 段）
    parts = path.lstrip('/').split('/', 3)
    if len(parts) < 3:
        return host, path  # 路径不完整，不重写

    user, repo, branch = parts[0], parts[1], parts[2]
    rest = parts[3] if len(parts) > 3 else ''
    new_path = f'/gh/{user}/{repo}@{branch}/{rest}' if rest else f'/gh/{user}/{repo}@{branch}'

    # min(index, len-1)：重试索引可能超出镜像数量（tries 由调用方决定），
    # 越界时锁在最后一个镜像，而不是抛 IndexError。
    mirror = cfg.raw_mirrors[min(index, len(cfg.raw_mirrors) - 1)]
    return mirror, new_path


# ECH 与 IP 解析的并行预取池。
# 两者都必须打 DNS（ECH 查 HTTPS RR、IP 查 A 记录），而原来的顺序是先
# provider.get 再 transport.request（内部 resolve_ips），等于白等较小那个。
# 实测 ECH 约 600ms、解析约 272ms。只有首次访问才真的耗时（之后都命中缓存），
# 而首次恰恰是用户感知最强的那一次。

# 空闲重置：距上次请求超过 `idle_reset_seconds` 就重建上游状态。
# ★ 为什么需要：用户锁屏/休眠一下午后，进程里可能留着已死的 socket、
#   已过期的 ECH（TTL 1 小时）和旧 IP；而唤醒后的网络往往刚恢复。
#   第一个请求逐个撞上去，就会触发「过期 + 超时 + 明文 RST + 冷却」的连锁。
_idle_lock = threading.Lock()
_last_activity = time.time()
# ECH 缺失提示限频：{host: 上次打印时间}，同一域名 60 秒内只提示一次。
_ech_missing_logged: dict[str, float] = {}


def _maybe_reset_after_idle(cfg: config.Config, provider: config.EchProvider) -> None:
    '''长时间无访问后重建 ECH 缓存与上游学习状态（锁屏/休眠场景）。'''
    global _last_activity
    now = time.time()
    with _idle_lock:
        idle = now - _last_activity
        _last_activity = now
    if idle < cfg.idle_reset_seconds:
        return
    log.info('已有 %.0f 分钟无访问，重建上游连接与加密配置', idle / 60)
    try:
        provider.clear()
        transport.reset_learning()
    except Exception as e:  # noqa: BLE001  重置失败不该阻断本次请求
        log.debug('[idle] 重建上游状态失败: %s', e)


def _log_ech_missing(host: str, src: str) -> None:
    '''ECH 缺失的提示限频：同名 60 秒内只打一条，避免刷屏。'''
    now = time.time()
    if now - _ech_missing_logged.get(host, 0.0) < 60:
        return
    _ech_missing_logged[host] = now
    log.warning('%s 未取得 ECH 配置（%s），已跳过明文尝试；恢复后会自动重试', host, src)


_prefetch_pool: ThreadPoolExecutor | None = None
_prefetch_pool_lock = threading.Lock()


def _get_prefetch_pool() -> ThreadPoolExecutor:
    '''取并行预取的线程池（懒创建 + 双检锁）。'''
    global _prefetch_pool
    if _prefetch_pool is None:
        with _prefetch_pool_lock:
            if _prefetch_pool is None:
                _prefetch_pool = ThreadPoolExecutor(
                    max_workers=4, thread_name_prefix='prefetch'
                )
    return _prefetch_pool


def _prefetch(
    host: str, cfg: config.Config, provider: config.EchProvider
) -> tuple[bytes | None, str]:
    '''并行取 ECH 配置与 IP 候选，返回 (ech_bytes, 来源说明)。

    ★ 解析结果只是「顺手填缓存」：失败时静默，由 transport.request
      自己报错，不把两件事的错误耦合在一起。
    '''
    pool = _get_prefetch_pool()
    t0 = time.time()
    f_ech = pool.submit(provider.get, host)
    f_ips = pool.submit(transport.resolve_ips, host, cfg)
    ech_bytes, src = f_ech.result()
    t_ech = (time.time() - t0) * 1000
    # ★ 需要 ECH 的域名没拿到配置时，调用方会立即快速失败，
    #   这里就不必等 IP 解析（实测会白等 1~3s）。取消不掉已开跑的查询，
    #   但至少不把等待转嫁给用户。
    if ech_bytes is None and transport.needs_ech(host):
        return ech_bytes, src
    ips_ok = True
    try:
        # ★ 只等 2s（原来 8s）：IP 解析只是「顺手填缓存」，请求本身走
        #   `_good_ip` + 池内会话，不依赖它。实测 DoH 抖动时 A 记录会卡满
        #   两次超时（8s），把本来能立即完成的请求拖到 8.9s。超时后解析
        #   线程会继续跑完并写缓存，不影响下一次。
        f_ips.result(timeout=2.0)
    except Exception:  # noqa: BLE001  解析失败交给 transport.request 处理
        ips_ok = False
    total = (time.time() - t0) * 1000
    # ★ 只有真的走了网络（>50ms）才记：命中缓存时两个 task 都是微秒级，
    #   每条请求都打会把日志文件刷满。
    if total > 50:
        log.debug(
            '[prefetch] %s ECH+解析 并行共 %.0fms（ECH %.0fms，IP 解析 %s）',
            host, total, t_ech, 'ok' if ips_ok else '2s 内未回，后台继续',
        )
    return ech_bytes, src


# raw 直连视为「不可用」的跳转状态码。
# ★ 为什么不能只看「有没有抛异常」：不服务 raw 的 IP（典型是 Azure 段）
#   会回 301 + 空 body，而 transport 把 3xx 当正常响应返回 —— 不做判定
#   就会把一个空 301 交给浏览器。实测 20.6.7.17 就是这个行为。
_RAW_UNUSABLE_REDIRECTS = frozenset({301, 302, 303, 307, 308})


def _raw_direct_usable(resp: transport.UpstreamResponse) -> bool:
    '''raw 直连拿到的响应能不能直接交给浏览器。'''
    if resp.status in _RAW_UNUSABLE_REDIRECTS:
        return False   # 该 IP 不服务这个 host，或要求跳转到别处
    if resp.status >= 500:
        return False   # 上游临时故障，交给镜像兜底
    return True        # 2xx / 206 / 304；4xx 是真实语义（token 过期、文件不存在）


def _close_body_iter(resp: transport.UpstreamResponse) -> None:
    '''放弃一条流式响应时，必须显式关掉迭代器。

    否则上游那条流会继续推数据，要等 GC 才被重置（_iter_body 的 finally
    里有 reset_stream，但它只在 close() 或回收时执行）。
    '''
    it = resp.body_iter
    if it is None:
        return
    close = getattr(it, 'close', None)
    if close is None:
        return
    try:
        close()
    except Exception:  # noqa: BLE001  关闭失败不值得打断主流程
        pass


def _fetch_raw_direct(
    host: str,
    path: str,
    cfg: config.Config,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
    stream: bool,
) -> tuple[transport.UpstreamResponse, str, bool]:
    '''直连 raw.githubusercontent.com（原样请求，不重写路径）。

    ★ 私有仓库的 Raw 链接带 ?token=，只有直连 GitHub 才能验证它。
    不可用的响应（3xx / 5xx，典型是不服务 raw 的 Azure 段回 301）在这里
    直接转成异常，让调用方换路，而不是把一个空 301 交给浏览器。
    '''
    resp, ip, acc = transport.request(
        host,
        path,
        cfg,
        None,  # raw 没有 ECH，走明文 SNI
        method=method,
        headers=headers,
        body=body,
        stream=stream,
        timeout=cfg.raw_direct_timeout,
    )
    if _raw_direct_usable(resp):
        log.debug('[proxy] → %s 直连 %s status=%d ip=%s', method, path, resp.status, ip)
        return resp, ip, acc
    _close_body_iter(resp)
    raise RuntimeError(f'raw 直连返回 {resp.status}（该 IP 不服务 raw）')


def _fetch_via_mirrors(
    host: str,
    path: str,
    cfg: config.Config,
    provider: config.EchProvider,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
    stream: bool,
) -> tuple[transport.UpstreamResponse, str, bool]:
    '''经 jsDelivr 镜像转发（非 raw 域名就是不重写的单次请求）。'''
    is_raw = host == 'raw.githubusercontent.com'
    tries = len(cfg.raw_mirrors) if (is_raw and cfg.raw_mirrors) else 1
    last_err: Exception | None = None

    for idx in range(tries):
        req_host, req_path = _rewrite_mirror(host, path, cfg, idx)

        ech_bytes, src = _prefetch(req_host, cfg, provider)
        log.debug('[proxy] → %s %s Host=%s ECH=%s', method, req_path, req_host, src)
        # ★ 需要 ECH 的域名拿不到配置时直接失败（2026-12-06）：
        #   它的明文 SNI 必被 RST，探测只会白等两轮并进 10s 冷却。
        #   下一次请求会重新取 ECH（否定缓存仅 60s）。
        if ech_bytes is None and transport.needs_ech(req_host):
            _log_ech_missing(req_host, src)
            raise RuntimeError(f'{req_host} 未取得 ECH 配置，请稍后重试')
        # 不再单独打“没有 ECH”的提示：上面 → 那行的 ECH 字段已经说明原因，
        # 而它会在每个请求上重复一遍，把日志刷满。

        try:
            return transport.request(
                req_host,
                req_path,
                cfg,
                ech_bytes,
                method=method,
                headers=headers,
                body=body,
                stream=stream,
            )
        except (RuntimeError, OSError, ssl.SSLError) as e:
            last_err = e
            if idx + 1 < tries:
                log.debug('[mirror] %s 失败（%s），换下一个', req_host, type(e).__name__)
            continue

    if last_err is None:  # 理论上不会发生（tries >= 1）
        raise RuntimeError(f'{host} 转发失败')
    raise last_err


def _fetch_upstream(
    host: str,
    path: str,
    cfg: config.Config,
    provider: config.EchProvider,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
    stream: bool = False,
) -> tuple[transport.UpstreamResponse, str, bool]:
    '''把请求转发到上游，返回 (响应, IP, ECH 是否生效)。

    h1 和 h2 两条路径都调这一个函数，避免重复代码、也避免两边行为不一致。

    【raw 的三种情况】
      ① 带 ?token=（私有仓库）→ **只走直连**，不回落镜像：镜像访问不到
         私有仓库（必然 404），而且会把用户的短期凭据发给第三方。
      ② raw_direct_first=False（默认）→ 镜像优先，镜像全挂才直连兜底。
         镜像吞吐实测约 443KB/s，直连只有 ~90KB/s，让公开文件走快路径。
      ③ raw_direct_first=True → 反过来，直连优先、镜像兜底。
    其它域名只请求一次（不重写）。
    '''
    _maybe_reset_after_idle(cfg, provider)
    is_raw = host == 'raw.githubusercontent.com'

    # ── ① 带 token：只能直连，绝不发给镜像 ────────────────
    if is_raw and 'token=' in path.lower():
        # 这条日志很有用：用户抱怨「私有仓库文件 404」时，
        # 先确认它有没有走到这个分支（走到了就说明没被镜像吃掉）。
        log.debug('[raw] 带 token（私有仓库链接），只走直连，不回落镜像')
        return _fetch_raw_direct(host, path, cfg, method, headers, body, stream)

    # ── ② 非 raw：单次转发 ───────────────────────────────
    if not is_raw:
        return _fetch_via_mirrors(
            host, path, cfg, provider, method, headers, body, stream
        )

    # ── ③ raw 且无 token：按配置决定顺序 ──────────────────
    if cfg.raw_direct_first:
        try:
            return _fetch_raw_direct(host, path, cfg, method, headers, body, stream)
        except (RuntimeError, OSError, ssl.SSLError) as e:
            log.debug('[raw] 直连失败（%s），回落镜像', type(e).__name__)
        return _fetch_via_mirrors(
            host, path, cfg, provider, method, headers, body, stream
        )

    try:
        return _fetch_via_mirrors(
            host, path, cfg, provider, method, headers, body, stream
        )
    except (RuntimeError, OSError, ssl.SSLError) as e:
        log.debug('[raw] 镜像全部失败（%s），尝试直连兜底', type(e).__name__)
    return _fetch_raw_direct(host, path, cfg, method, headers, body, stream)


# ═══════════════════════════════════════════════════════════════════
# HTTP/2 服务端（浏览器 → 本地代理）
# ═══════════════════════════════════════════════════════════════════
#
# 【为什么要支持 h2】
# 浏览器对同一个域名最多只开 **6 条** HTTP/1.1 连接。一个页面有上百个
# 资源时要排 17 轮，每轮都等一次到 CF 的往返（实测 ~200ms），
# 光排队就 3 秒多。换成 h2 后浏览器用一条连接并发所有请求，几乎消除排队。
#
# 【并发模型】
#   读线程（handle 所在线程）   → 收帧、组装请求、丢给线程池
#   线程池（几个工作线程）    → 调 transport 转发、回写响应
#   写线程（h2-writer）      → 从队列取帧、独占 socket 发送
#   三者共享 h2 连接对象：state_lock 保护结构状态，帧必须"锁内入队"
#   才能保证发送顺序（sendall 已移到写线程，不再阻塞读锁）。
#
# 【发送流控】
# h2 规定发送方要等接收方给窗口（WINDOW_UPDATE）。大响应会被卡住，
# 所以窗口不足时必须**释放锁**去等，收到 WindowUpdated 再继续。
# 绝不能持锁等——读线程也需要那把锁，会死锁。


class _H2ReqState:
    '''一个来自浏览器的请求流，边收边攒。'''

    __slots__ = ('headers', 'body_parts', 'size')

    def __init__(self) -> None:
        self.headers: list[tuple[str, str]] = []
        self.body_parts: list[bytes] = []
        self.size = 0  # 已收到的字节数，用于卡住异常大的上传


# 单个请求体的上限。
# 本工具主要转发 GET；带 body 的只有 Turnstile 的 POST（实测约 35KB）。
# 给 16MB 足够宽裕，同时能防住恶意客户端用超大上传把内存吃光。
MAX_H2_BODY = 16 * 1024 * 1024


class _DaemonPool:
    '''弹性 **daemon** 线程池：按需创建、空闲回收，workers 只是**上限**。

    【为什么不用 concurrent.futures.ThreadPoolExecutor】
    它的工作线程是 **non-daemon** 的。解释器退出时会 join 这些线程，
    而我们的任务要等上游响应（最长 60 秒）。结果就是：用户按 Ctrl+C
    或关窗口时，如果正好有请求在飞，进程要挂到它超时才退——
    看起来完全就像“关不掉”。

    daemon 线程在解释器退出时直接被终止，不会拖住退出。

    【为什么是弹性的】
    固定池在两种场景都不合适：
      - 打开网页的瞬间会同时涌入上百个请求（实测排队 depth 峰值 70），
        而其中相当一部分只是阻塞在「等建会话」的锁上，白占线程；
      - 空闲时那些线程纯属占着（每个线程有栈内存 + 调度开销）。
    所以只在上限内按需创建，空闲超过 IDLE_TIMEOUT 就退出，
    只留 MIN_IDLE 个作为“接单口”，避免每个新请求都触发一次线程创建。
    '''

    # 空闲这么久就释放（除保留的最小值外）
    IDLE_TIMEOUT = 60.0
    # 至少保留几个常驻线程：太少会让每个突发请求的第一下都要新建线程
    MIN_IDLE = 1

    def __init__(self, workers: int, name: str = 'h2fwd') -> None:
        # ★ workers 现在是**上限**（并发峰值），不是常驻数量
        self._max = max(1, workers)
        self._queue: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self._active = 0    # 正在执行任务的线程数
        self._waiting = 0   # 正阻塞在 queue.get() 的空闲线程数
        self._spawned = 0   # 当前存活线程总数
        self._seq = 0
        self._name = name
        # 先起一个，让空闲期也有“接单口”
        with self._lock:
            self._spawn()

    def _spawn(self) -> None:
        '''新建一个工作线程（调用时须持 self._lock）。'''
        self._spawned += 1
        self._seq += 1
        threading.Thread(
            target=self._run, name=f'{self._name}-{self._seq}', daemon=True
        ).start()

    def _run(self) -> None:
        while True:
            with self._lock:
                self._waiting += 1
            try:
                fn, args = self._queue.get(timeout=self.IDLE_TIMEOUT)
            except queue.Empty:
                with self._lock:
                    self._waiting -= 1
                    # 超出最小保留数就先退出；下次 submit 会按需拉起
                    if self._spawned > self.MIN_IDLE:
                        self._spawned -= 1
                        return
                continue
            with self._lock:
                self._waiting -= 1
                self._active += 1
            t0 = time.time()
            try:
                fn(*args)
            except Exception as e:  # noqa: BLE001
                log.debug('[proxy] 线程池任务异常: %s', e)
            finally:
                dt = time.time() - t0
                with self._lock:
                    self._active -= 1
                    active = self._active
                # [perf] 单个任务超过 5 秒 = 可能在占住 worker（长轮询就是典型）。
                # 配合 submit 里的排队深度，能判断池子是不是被饿死了。
                if dt >= 5:
                    log.debug(
                        '[perf] %s 长任务 %.1fs（active=%d）', self._name, dt, active
                    )

    def submit(self, fn, *args) -> None:
        depth = self._queue.qsize()
        # [perf] 队列非空说明所有 worker 都在忙——这就是“越用越卡”的信号。
        # 只在 depth 是 10 的倍数时打：每请求一行会把日志刷满。
        if depth > 0 and depth % 10 == 0:
            log.debug('[perf] %s 排队 depth=%d', self._name, depth)
        self._queue.put((fn, args))
        # ★ 扩容判定：队列里的积压比空闲线程还多，且没到上限 → 补一个。
        #   不能只判「空闲线程为 0」：那会在“所有线程都在等建会话锁”时
        #   才扩容，而那时请求已经堆很久了。
        with self._lock:
            if self._queue.qsize() > self._waiting and self._spawned < self._max:
                self._spawn()


# 转发线程池：按域名族分开，不同站点互不抢 worker。
#
# 每个域名族一个池，**workers 是并发上限**（池是弹性的：按需创建、
# 空闲 60s 回收，常驻只留 1 个）。所以可以放心把上限设高：
#   平时只有几个线程在跑，不会白占资源；突发时又能拉起来。
#
# 上限的由来（实测）：打开一个 Discourse 页面会在几秒内涌入 300+ 个请求，
# 而其中最多 30 个同时阻塞在「等建会话锁」上。固定 32 上限时，
# 剩下 2 个 worker 要消化其余请求，队列积压到 depth=70，
# 单请求被拖到 4.3s。提到 64 后，等锁的那 30 个之外仍有 34 个可用。
#
#   linux.do（含所有子域）  64 上限
#   idcflare.com           64 上限
#   github.com / githubusercontent.com / githubassets.com  16 上限（链路慢）
_SLOW_POOL_KEYS = ('github.com', 'githubusercontent.com', 'githubassets.com')
_DEFAULT_POOL_WORKERS = 64
_SLOW_POOL_WORKERS = 16

_pools: dict[str, _DaemonPool] = {}
_pools_lock = threading.Lock()


def _pool_key(host: str, cfg: config.Config) -> str:
    '''把 host 归到最顶层（最短）的匹配域名，作为池的 key。

    connect.linux.do / go.linux.do 都归到 linux.do 同一个池；
    idcflare.com 和 github.com 各自独立。
    '''
    matches = [d for d in cfg.proxy_domains if host == d or host.endswith('.' + d)]
    # 未匹配的 host（扫描器 / 畸形请求）共用一个兜底池，
    # 否则每个未知 host 都会新建一个池（每个池都常驻线程）。
    return min(matches, key=len) if matches else '(other)'


def _get_pool(key: str) -> _DaemonPool:
    # 快路径：池已存在时无锁返回（高并发提交时避免每次抢锁）
    pool = _pools.get(key)
    if pool is not None:
        return pool
    with _pools_lock:
        pool = _pools.get(key)
        if pool is None:
            if key == '(other)':
                # 未知 host 只会得到 421，几个 worker 就够
                workers = 8
            elif key in _SLOW_POOL_KEYS:
                workers = _SLOW_POOL_WORKERS
            else:
                workers = _DEFAULT_POOL_WORKERS
            pool = _DaemonPool(workers=workers, name=f'h2-{key[:16]}')
            _pools[key] = pool
        return pool


def _pool_for(host: str, cfg: config.Config) -> _DaemonPool:
    '''按域名族选池：不同站点互不抢 worker。'''
    return _get_pool(_pool_key(host, cfg))


def _parse_h2_request(headers: list[tuple[str, str]]) -> tuple[str, str, str, dict[str, str]]:
    '''把 h2 请求头拆成 (方法, 路径, 主机名, 普通头字典)。'''
    method = 'GET'
    path = '/'
    host = ''
    out: dict[str, str] = {}
    for name, value in headers:
        if name == ':method':
            method = value
        elif name == ':path':
            path = value
        elif name == ':authority' and not host:
            host = value
        elif name.startswith(':'):
            continue  # 其它伪头（:scheme / :status）直接忽略
        else:
            out[name] = value
    if not host:
        host = out.get('host', '')  # 极少数客户端用 host 头
    return method, path, host.split(':')[0].strip().lower(), out


def _serve_h2(tls: ssl.SSLSocket, cfg: config.Config, provider: config.EchProvider) -> None:
    '''处理一条来自浏览器的 HTTP/2 连接，把每个流并行转发到上游。'''
    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False, header_encoding='utf-8')
    )
    state_lock = threading.Lock()    # 保护 conn 的结构性状态
    window_event = threading.Event()  # 任一窗口更新就唤醒等待者
    streams: dict[int, _H2ReqState] = {}
    closing = threading.Event()
    # 帧的发送队列 + 唯一写线程。
    # ★ 不在 state_lock 内直接 sendall：客户端读得慢时 sendall 会阻塞，
    #   而读线程也要拿 state_lock，结果连 WINDOW_UPDATE 都读不进来，
    #   整条连接卡到 socket 超时。改成「锁内入队、单线程按序发送」，
    #   帧顺序由队列保证，读线程不再被写阻塞。
    write_queue: queue.Queue[bytes | None] = queue.Queue()

    def _writer() -> None:
        '''唯一的 socket 写线程：从队列取帧并按顺序发出去。'''
        while True:
            data = write_queue.get()
            if data is None:
                return
            try:
                tls.sendall(data)
            except (OSError, ssl.SSLError) as e:
                log.debug('[proxy] h2 写失败，关闭连接: %s', e)
                closing.set()
                window_event.set()
                # ★ 必须真的关掉 socket：读线程还阻塞在 tls.recv，
                #   只置 closing 它看不到，要等下一个 read_timeout（60s）
                #   才醒，期间连接和线程都白占着。关掉 socket 能让 recv
                #   立刻抛 OSError 返回。
                try:
                    tls.close()
                except OSError:
                    pass
                return

    threading.Thread(target=_writer, name='h2-writer', daemon=True).start()

    def _queue_locked() -> None:
        '''把累积的帧放进发送队列（调用时须持 state_lock）。

        入队不能离开锁：否则两个线程可能把自己的帧乱序塞进队列。
        入队本身是非阻塞的，所以不会像 sendall 那样卡住读线程。
        '''
        data = conn.data_to_send()
        if data:
            write_queue.put(data)

    conn.initiate_connection()
    # ★ 把接收窗口从默认 64KB 放大（与上游那条连接共用同一份设置）。
    #   浏览器→代理这一段也是 h2，默认窗口会让上传/请求体被逐窗卡住。
    transport.apply_h2_windows(conn)
    with state_lock:
        _queue_locked()

    def _send_simple(stream_id: int, status: int, message: str) -> None:
        '''发一个纯文本的错误响应。'''
        body = f'{status} {message}\n'.encode()
        with state_lock:
            if closing.is_set():
                return
            try:
                conn.send_headers(
                    stream_id,
                    [
                        (':status', str(status)),
                        ('content-type', 'text/plain; charset=utf-8'),
                        ('content-length', str(len(body))),
                    ],
                    end_stream=False,
                )
                conn.send_data(stream_id, body, end_stream=True)
                _queue_locked()
            except (h2.exceptions.H2Error, KeyError):
                pass

    def _reset_stream(stream_id: int) -> None:
        '''重置一条流，让浏览器走它自己的网络错误处理。

        ★ 为什么不自造 502 页面：目标服务器连一个字节都没返回时，
          任何“页面”都是我们编的。直接 reset 掉这条流，浏览器会显示
          它自己的「无法访问此网站 / ERR_CONNECTION_RESET」，与真实
          服务器不可达时的体验完全一致，页面上不留任何代理痕迹。
        ★ 只要上游回了任何 HTTP 响应（含 4xx/5xx），它会被原样透传，
          根本走不到这里。
        '''
        with state_lock:
            if closing.is_set():
                return
            try:
                conn.reset_stream(stream_id)
                _queue_locked()
            except (h2.exceptions.H2Error, KeyError):
                pass

    def _send_body(stream_id: int, body: bytes) -> None:
        '''分片发送响应体，窗口不足时等 WINDOW_UPDATE。

        ★ 有两个容易写错的地方：
        ① clear() 必须在**锁内**。读线程的 set() 也在锁内，
           两者用同一把锁才能保证「清完等待」不会把已经到来的
           窗口更新通知漏掉——否则会白等满 30 秒。
        ② 必须给总超时。否则客户端卡死不更新窗口时，
           这个工作线程会被永久占用，拖垮后面的请求。
        '''
        pos = 0
        total = len(body)
        deadline = time.time() + 120  # 单个响应体的发送总时限
        while pos < total:
            with state_lock:
                if closing.is_set():
                    return
                try:
                    window = conn.local_flow_control_window(stream_id)
                except (h2.exceptions.H2Error, KeyError):
                    # 流已被对端关闭/重置，再取窗口会抛错
                    return
                if window > 0:
                    # ★ 一次把整个可用窗口发完（h2 库会自己按
                    #   max_outbound_frame_size 切帧），然后只入队一次。
                    #   原来每轮只发一帧（16KB）、每帧一次入队 + 一次
                    #   sendall，大响应的系统调用次数被放大了一个量级。
                    end = min(pos + window, total)
                    try:
                        while pos < end:
                            piece = body[pos : pos + conn.max_outbound_frame_size]
                            conn.send_data(
                                stream_id,
                                piece,
                                end_stream=(pos + len(piece) >= total),
                            )
                            pos += len(piece)
                    except (h2.exceptions.H2Error, KeyError):
                        return  # 流已被对端重置，没必要继续
                    _queue_locked()
                    continue
                # 窗口用尽：在锁内清标记，然后到锁外去等
                window_event.clear()

            if time.time() > deadline:
                log.debug('[proxy] 发送响应体超时 stream=%s（已发 %d/%d），重置该流', stream_id, pos, total)
                with state_lock:
                    if not closing.is_set():
                        try:
                            conn.reset_stream(stream_id)
                            _queue_locked()
                        except (h2.exceptions.H2Error, KeyError):
                            pass
                return
            window_event.wait(timeout=30)

    def _send_stream(stream_id: int, chunks) -> int:
        '''把响应体逐块发出去（流式），返回实际发出的字节数。

        与 _send_body 的区别：数据不是一次性到齐的，而是边收边发。
        窗口不足时同样释放锁等 WINDOW_UPDATE；正常结束补一个空
        DATA + END_STREAM，异常结束则重置流（不能只发 END，否则
        浏览器会把截断的内容当完整响应）。
        '''
        sent = 0
        ok = False
        deadline = time.time() + 300  # 单个响应体的发送总时限
        try:
            for chunk in chunks:
                pos = 0
                while pos < len(chunk):
                    with state_lock:
                        if closing.is_set():
                            return sent
                        try:
                            window = conn.local_flow_control_window(stream_id)
                        except (h2.exceptions.H2Error, KeyError):
                            return sent
                        if window > 0:
                            # 同 _send_body：整窗一次发完，只入队一次
                            end = min(pos + window, len(chunk))
                            try:
                                while pos < end:
                                    piece = chunk[
                                        pos : pos + conn.max_outbound_frame_size
                                    ]
                                    conn.send_data(stream_id, piece, end_stream=False)
                                    pos += len(piece)
                                    sent += len(piece)
                            except (h2.exceptions.H2Error, KeyError):
                                return sent
                            _queue_locked()
                            continue
                        window_event.clear()
                    if time.time() > deadline:
                        log.debug('[proxy] 流式发送超时 stream=%s', stream_id)
                        return sent
                    window_event.wait(timeout=30)
            ok = True
        finally:
            # 显式关闭上游生成器：generator 的 finally 只在 close() 或
            # 垃圾回收时执行，而回收时机在语言层面不保证（CPython 只是
            # 碰巧靠引用计数及时）。不关的话，上游那条流可能继续推数据，
            # 要等下一次 GC 才被重置。
            close = getattr(chunks, 'close', None)
            if close is not None:
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass
            # ★ 不能在 finally 里 return：那会吞掉 chunks 迭代抛出的异常
            with state_lock:
                if not closing.is_set():
                    try:
                        if ok:
                            conn.send_data(stream_id, b'', end_stream=True)
                        else:
                            conn.reset_stream(stream_id)
                        _queue_locked()
                    # ★ KeyError：客户端提前断开时 h2 库已经把这条流从
                    #   conn.streams 里删掉了，send_data / reset_stream 内部
                    #   的 self.streams[stream_id] 就会抛 KeyError。
                    #   这不是错误（对方已经不想要数据了），静默处理即可。
                    except (h2.exceptions.H2Error, KeyError):
                        pass
        return sent

    def _forward(
        stream_id: int,
        method: str,
        path: str,
        host: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        '''在池线程里转发一个请求并回写响应。'''
        try:
            if not host or not cfg.matches(host):
                # 421 Misdirected Request：字面意思“你找错人了”。
                # ★ 响应体不列接管域名（那是内部配置），只给一句标准说明；
                #   到底哪个 host 没被接管，日志里有。
                log.debug('域名 %s 不在接管列表，返回 421', host or '(空)')
                _send_simple(stream_id, 421, '请求被导向错误的服务器')
                return

            # 转发（含：镜像重写、ECH 获取、多镜像回退）
            t0 = time.time()
            resp, ip, acc = _fetch_upstream(
                host, path, cfg, provider, method, headers, body or None, stream=True
            )
            streaming = resp.body_iter is not None
            elapsed = time.time() - t0
            # 流式时 resp.body 是空的，大小只能从上游的 content-length 拿；
            # 没有（chunked）才留空。普通用户看到的就是真实总大小。
            cl = ''
            if streaming:
                cl = next(
                    (v for k, v in resp.headers if k.lower() == 'content-length'), ''
                )
            if cl.isdigit():
                size_col = f'  {_human_size(int(cl)):>10}'
            elif not streaming:
                size_col = f'  {_human_size(len(resp.body)):>10}'
            else:
                # chunked 没有长度信息，显示 0 B 占位，让大小列始终对齐
                size_col = f'  {_human_size(0):>10}'
            # 5xx 用 WARNING 级别：控制台默认只显示 INFO 及以上，
            # 这样服务端错误在屏幕上会明显不同（同时也会进日志文件）。
            log.log(
                logging.WARNING if resp.status >= 500 else logging.INFO,
                '[%d] %-4s %-30s %7.2fs%s',
                resp.status,
                method,
                _short(path),
                elapsed,
                size_col,
            )
            log.debug(
                '[proxy]     ↑ IP=%s ECH=%s 原始字节=%s Host=%s',
                ip,
                '是' if acc else '否',
                len(resp.body) if not streaming else '流式',
                host,
            )

            out_headers = [(':status', str(resp.status))]
            for k, v in resp.headers:
                kl = k.lower()
                if kl in HOP_BY_HOP or kl in ('transfer-encoding', 'connection'):
                    continue
                if kl == 'content-length':
                    continue
                out_headers.append((kl, v))
            if streaming:
                # 流式：透传上游的长度（若有），浏览器才好显示进度
                if cl:
                    out_headers.append(('content-length', cl))
            else:
                out_headers.append(('content-length', str(len(resp.body))))

            with state_lock:
                if closing.is_set():
                    return
                try:
                    conn.send_headers(
                        stream_id,
                        out_headers,
                        # 只有「非流式且 body 为空」才在头里就结束流；
                        # 否则要等 body 发完再 END_STREAM，提前结束会截断响应。
                        end_stream=(not streaming and not resp.body),
                    )
                except (h2.exceptions.H2Error, KeyError) as e:
                    log.debug('[proxy] 发送响应头失败 stream=%s: %s', stream_id, e)
                    return
                _queue_locked()
            if streaming:
                sent = _send_stream(stream_id, resp.body_iter)
                if not cl.isdigit() and sent:
                    # chunked / 畸形 content-length：等 body 发完才知道真实大小，补一行。
                    # 缩进 6 空格：与「[200] 」前缀等宽，正好对齐到路径列。
                    log.info('      ↳ 实际传输 %s', _human_size(sent))
            elif resp.body:
                _send_body(stream_id, resp.body)

        except (RuntimeError, OSError, ssl.SSLError) as e:
            # 列结构与成功行保持一致（耗时、大小两列用 - 占位），
            # 否则失败行与上面那些 [200] 行会对不齐，一排看下去很跳。
            log.error(
                '[ERR] %-4s %-30s %8s  %10s  %s（%s）',
                method, _short(path), '-', '-', _short_error(e), host,
            )
            log.debug('错误详情：%s: %s', type(e).__name__, e)
            # ★ 不返回任何自造响应：直接重置这条流，让浏览器显示它自己的
            #   「无法访问此网站」。页面上不会出现任何代理的痕迹。
            _reset_stream(stream_id)
        except Exception as e:  # noqa: BLE001
            # 内部错误：浏览器已经拿到 500，控制台不需要再喷异常细节
            log.debug('处理请求时出现意外错误：%s: %s', type(e).__name__, e, exc_info=True)
            _send_simple(stream_id, 500, '内部错误')

    # ★ 池不再在这里固定：每个请求按域名选池（见 _pool_for）。
    try:
        while True:
            try:
                data = tls.recv(65535)
            except TimeoutError:
                # 空闲超时不是错误：h2 连接可以长时间没数据。
                # 当成断开的话，浏览器每次都要重建连接。
                continue
            if not data:
                break
            to_submit: list[tuple] = []
            with state_lock:
                events = conn.receive_data(data)
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        st = streams.get(ev.stream_id)
                        if st is None:
                            st = _H2ReqState()
                            streams[ev.stream_id] = st
                        for name, value in ev.headers:
                            nm = name.decode('latin-1') if isinstance(name, bytes) else str(name)
                            val = value.decode('latin-1') if isinstance(value, bytes) else str(value)
                            st.headers.append((nm, val))
                    elif isinstance(ev, h2.events.DataReceived):
                        st = streams.get(ev.stream_id)
                        if st is not None:
                            st.body_parts.append(ev.data)
                            st.size += len(ev.data)
                            if st.size > MAX_H2_BODY:
                                # 异常大的上传：丢弃这个流，但仍要 ack，
                                # 否则流控窗口不释放，后面的请求会卡死。
                                streams.pop(ev.stream_id, None)
                                log.debug(
                                    '[proxy] 请求体超过上限 %d 字节，已拒绝 stream=%s',
                                    MAX_H2_BODY, ev.stream_id,
                                )
                                try:
                                    conn.reset_stream(ev.stream_id)
                                except (h2.exceptions.H2Error, KeyError):
                                    pass
                        try:
                            conn.acknowledge_received_data(
                                ev.flow_controlled_length, ev.stream_id
                            )
                        except (h2.exceptions.H2Error, KeyError):
                            pass
                    elif isinstance(ev, h2.events.StreamEnded):
                        st = streams.pop(ev.stream_id, None)
                        if st is not None:
                            method, path, host, hdrs = _parse_h2_request(st.headers)
                            body = b''.join(st.body_parts)
                            to_submit.append(
                                (ev.stream_id, method, path, host, hdrs, body)
                            )
                    elif isinstance(ev, h2.events.StreamReset):
                        streams.pop(ev.stream_id, None)
                    elif isinstance(ev, h2.events.WindowUpdated):
                        window_event.set()
                _queue_locked()
            # ★ 提交必须在锁外：_pool_for 首次遇到某个域名族时要创建池
            #   （启动一池线程），在 state_lock 里做会卡住读线程。
            for args in to_submit:
                _pool_for(args[3], cfg).submit(_forward, *args)
    except h2.exceptions.H2Error as e:
        # 浏览器发了畸形帧 / 流状态错乱：记下来并优雅结束，
        # 不让一个协议错误把整条连接上所有未完成流一起打断
        # （否则浏览器会报 net::ERR_CONNECTION_CLOSED）。
        # ★ 这里**不**加 KeyError：连接级循环不该出现它，
        #   真出现就是代码 bug，应该报出来而不是静默吞掉。
        log.debug('[proxy] h2 协议错误，连接结束: %s', e)
    except (OSError, ssl.SSLError) as e:
        log.debug('[proxy] h2 连接结束: %s', e)
    finally:
        closing.set()
        window_event.set()  # 唤醒还在等窗口的发送线程
        write_queue.put(None)  # 让写线程退出（排在已入队的帧后面）
        # 注意：不要 shutdown 全局池。这条连接结束了，
        # 但其他 h2 连接可能还在用它。
        # 池里都是 daemon 线程，进程退出时系统会自动清理。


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
        # 区分两种“握手失败”：
        #   ① 客户端预连接后不用 / 主动断开 → EOF / Reset —— 正常现象，
        #      浏览器每加载一个页面都会产生几条，刷 WARNING 会把日志淹没。
        #   ② 真正的 TLS 错误（协议不匹配、证书问题）→ 应保留 WARNING。
        msg = str(e)
        if any(k in msg for k in ('UNEXPECTED_EOF', 'ConnectionReset', 'ConnectionAborted', 'timed out')):
            log.debug('[proxy] TLS 握手未完成（客户端 %s:%s）: %s', peer[0], peer[1], e)
        else:
            # 真正的 TLS 错误（协议不匹配、证书问题）→ 同样只进文件：
            # 客户端 IP:端口和异常文本对用户无意义，且这类错误通常是对方客户端的问题
            log.debug('[proxy] TLS 握手失败（客户端 %s:%s）: %s', peer[0], peer[1], e)
        conn.close()
        return
    log.debug('[proxy] 客户端已连接 %s:%s (ALPN=%s)', peer[0], peer[1], tls.selected_alpn_protocol())
    tls.settimeout(cfg.read_timeout)

    # 浏览器协商到 h2 就走多路复用路径；否则退回 h1（兼容老客户端）
    if tls.selected_alpn_protocol() == 'h2':
        try:
            _serve_h2(tls, cfg, provider)
        except Exception as e:  # noqa: BLE001
            log.debug('[proxy] h2 连接处理异常：%s', e, exc_info=True)
        finally:
            try:
                tls.close()
            except OSError:
                pass
        return

    buf = b''
    try:
        while True:
            req, buf = read_request(tls, buf)
            if req is None:
                break
            host = req.host
            if not host or not cfg.matches(host):
                log.debug('域名 %s 不在接管列表，返回 421', host or '(空)')
                _error(tls, 421, 'Misdirected Request', '请求被导向错误的服务器')
                break
            fwd = {k: v for k, v in req.headers if k.lower() not in HOP_BY_HOP and k.lower() != 'host'}
            t0 = time.time()
            try:
                # 转发（含：镜像重写、ECH 获取、多镜像回退）
                resp, ip, acc = _fetch_upstream(
                    host, req.target, cfg, provider, req.method, fwd, req.body or None
                )
                _respond(tls, resp.status, resp.reason, resp.headers, resp.body)
                elapsed = time.time() - t0
                # 控制台一行说完；IP/ECH 这类细节只进文件
                # 与 h2 路径保持同一种格式：有确切大小时才追加列
                size_col = f'  {_human_size(len(resp.body)):>10}'
                log.log(
                    logging.WARNING if resp.status >= 500 else logging.INFO,
                    '[%d] %-4s %-30s %7.2fs%s',
                    resp.status,
                    req.method,
                    _short(req.target),
                    elapsed,
                    size_col,
                )
                log.debug('[proxy]     ↑ IP=%s ECH=%s 原始字节=%d Host=%s', ip, '是' if acc else '否', len(resp.body), host)
            except (RuntimeError, OSError, ssl.SSLError) as e:
                # 列结构与成功行保持一致（耗时、大小两列用 - 占位），见 h2 路径同处说明
                log.error(
                    '[ERR] %-4s %-30s %8s  %10s  %s（%s）',
                    req.method, _short(req.target), '-', '-', _short_error(e), host,
                )
                log.debug('错误详情：%s: %s', type(e).__name__, e)
                # ★ 同上：不返回自造响应，直接断开连接（浏览器走自己的
                #   网络错误处理）
                break
            if not req.keep_alive:
                break
    except (ConnectionError, ValueError, OSError) as e:
        log.debug('[proxy] 连接结束 %s:%s: %s', peer[0], peer[1], e)
    except Exception as e:  # noqa: BLE001
        # 兵底：请求线程里任何未预料异常都不应该把 traceback 喷到用户面前，
        # 连一行 error 也不给——浏览器端已经有响应，用户看不到任何影响。
        # 完整堆栈只进文件。
        log.debug('处理请求时出现意外错误：%s: %s', type(e).__name__, e, exc_info=True)
    finally:
        try:
            tls.close()
        except OSError:
            pass


# 启动预热的域名：只有这三个（用户指定）。
# 其余域名——包括它们的子域（wiki.linux.do / api.github.com /
# raw.githubusercontent.com ...）——在第一次被访问时按需解析 + 学最优 IP，
# 之后直接取内存，不再付解析代价。
# ★ 除了三个主域，还要预热「每次开页面必定被请求」的静态资源域。
#   实测这些域名的首次冷启动要 3~6s（解析 + 选 IP + 握手），
#   而 github.com 页面一加载就会并发请求它们——不预热就等于把这
#   3~6s 直接摆在用户首屏上。
_WARM_HOSTS = (
    'linux.do',
    'github.com',
    'idcflare.com',
    # 静态资源 / 图片 / API：主页加载时的固定成员
    'github.githubassets.com',         # JS / CSS
    'avatars.githubusercontent.com',   # 头像
    'camo.githubusercontent.com',      # 用户上传的图片
    'api.github.com',                  # 页面里的 API 调用
    # ★ 单次刷新就有 ~28 个请求（首页第 4 多：idcflare 612 > githubassets 292
    #   > github.com 43 > collector 28），此前一直没预热。首次建会话要付
    #   ~2s（ECH 882ms + 解析 752ms + 测速排序 1087ms，实测量级），
    #   这笔成本直接挂在首屏上。
    'collector.github.com',            # 页面遥测 / 分析上报
    # ★ 没有加入的两个：
    #   alive.github.com —— 请求根路径得到 404 + 19 字节，是后台心跳，
    #     异步执行不阻塞渲染，预热它只会拖慢启动。
)

# 预热并发上限。不能全放：每个域名内部还会并发探测 `probe_top_n`（当前 15）个候选，
# 3 × 15 = 45 条 TLS 同时建连容易被对端限流。
_WARM_CONCURRENCY = 3

# ★ 浏览器启动时默认打开的首页。它的预热**同步等握手完成**后才放行
#   打开浏览器——否则页面首屏会和预热抢同一批 DoH / TLS 资源，
#   等干预热白做了（首屏仍然是冷启动）。
DEFAULT_HOME_HOST = 'linux.do'
_home_warmed = threading.Event()


def wait_home_warmed(timeout: float = 5.0) -> bool:
    '''等默认首页（linux.do）预热完成，带超时。

    返回 True = 预热好了；False = 超时了。
    两种都应该继续打开浏览器（超时时首屏会自己建会话），
    但不能把用户卡死在启动阶段。
    '''
    return _home_warmed.wait(timeout)


def _warm(cfg: config.Config, provider: config.EchProvider) -> None:
    '''启动后在后台预热常驻域名的上游连接。

    为什么不是全量预热：每个域名要付完整的「解析 + 选 IP + 握手」代价
    （实测 3~6s），把 49 个域名全预热会把启动拖到几分钟。
    这里只预热「每次开页面必定被请求」的那几个，其余按需学习。

    ★ 并发预热（上限见 _WARM_CONCURRENCY）：原来逐个串行，每个域名
      光「解析 + 取 ECH」就要 ~900ms，7 个域名就是 6s 多——预热窗口
      里用户已经打开的页面享受不到任何好处。DoH 已改成多连接池
      （每端点 4 条），并发是有效的。
    '''
    log.debug(
        '[warm] 预热开始：%d 个域名，并发上限 %d', len(_WARM_HOSTS), _WARM_CONCURRENCY,
    )
    sem = threading.Semaphore(_WARM_CONCURRENCY)

    def _one(host: str) -> None:
        with sem:
            # 计时只覆盖「解析 + 取 ECH + 发起 warm」这一段；
            # 真正的握手在 transport.warm 的线程里，耗时看那里的
            # 「已预热 X 的上游连接（Nms）」。
            t0 = time.time()
            try:
                # ★ 必须走完整候选流程（GitHub 是三源，其他是 DoH + 测速 + 预检）。
                #   不能先用单端点查一次再拿它去填缓存：那样后面的真实请求
                #   会命中这份拿来的缓存，测速排序和预检全被绕过。
                ips = transport.resolve_ips(host, cfg)
                if not ips:
                    log.debug(
                        '[warm] 跳过预热 %s：无可用候选（%.0fms）',
                        host, (time.time() - t0) * 1000,
                    )
                    return
                raw, _src = provider.get(host)
                # ★ 需要 ECH 的域名在拿不到配置时跳过预热（2026-12-06）：
                #   否则 warm → _new 会直接抛错，日志里反复出现预热失败；
                #   首页仍放行浏览器，避免让用户白等 5 秒。
                if raw is None and transport.needs_ech(host):
                    log.debug('[warm] 跳过预热 %s：未取得 ECH 配置（不阻塞浏览器）', host)
                    if host == DEFAULT_HOME_HOST:
                        _home_warmed.set()
                    return
                # ★ 默认首页同步等握手（wait=True），完成后放行浏览器；
                #   其他域名保持异步，不阻塞预热队列。
                is_home = host == DEFAULT_HOME_HOST
                transport.warm(host, cfg, raw, wait=is_home)
                log.debug(
                    '[warm] 预热 %s %s（解析+ECH %.0fms）',
                    host, '完成' if is_home else '已发起，握手在后台',
                    (time.time() - t0) * 1000,
                )
                if is_home:
                    _home_warmed.set()
            except Exception as e:  # noqa: BLE001  预热失败不能影响主流程
                # 预热是尽力而为：失败不报 WARNING，实际请求时会再试一次
                log.debug(
                    '[warm] 预热 %s 失败（%.0fms，将在实际请求时重试）：%s',
                    host, (time.time() - t0) * 1000, e,
                )

    for host in _WARM_HOSTS:
        threading.Thread(
            target=_one, args=(host,), name=f'warm-{host}', daemon=True
        ).start()


def serve(
    cfg: config.Config,
    provider: config.EchProvider,
    cert_dir,
    on_ready=None,
    on_close=None,
) -> None:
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
      只能靠捕获系统事件（CTRL_CLOSE_EVENT）。

    ④ ★ on_close 为什么必须在 handler 里执行，不能依赖 finally？
      对 CTRL_CLOSE_EVENT，Windows 在 handler 返回后**立即终止进程**，
      主线程根本来不及从 accept() 返回到 finally。
      实测后果：点 X 关窗口后 hosts 残留，下次双击会被判定为“还开着”，
      反而弹“加速已关闭”的提示。
      所以清理（还原 hosts）必须在这个 handler 里同步做完。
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
    # ★ 优先协商 h2：浏览器用一条连接并发所有资源，
    # 不用再受 HTTP/1.1 「同一域名最多 6 连接」的限制。
    # 老客户端不支持 h2 时自动退回 http/1.1。
    ctx.set_alpn_protocols(['h2', 'http/1.1'])

    # ★ 监听 0.0.0.0 / :: 等于把「本地终结代理」暴露到整个局域网：
    #   代理本身没有任何认证，同网段任何人都能借它访问被接管的站点。
    #   默认值是回环地址，只有用户手动配成通配地址才会走到这里。
    if cfg.listen_host in ('0.0.0.0', '::', ''):
        log.warning(
            '监听 %s 会把本代理暴露到局域网（无认证），建议改成回环地址',
            cfg.listen_host or '(空)',
        )

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cfg.listen_host, cfg.listen_port))
    srv.listen(128)
    # Windows 没有 EINTR：阻塞中的 accept() 不会被 Ctrl+C 打断，
    # 主线程会永远卡在这一行，信号投递不进来。靠超时让循环定期
    # 回到字节码层，Ctrl+C 才能在 0.5 秒内生效。
    srv.settimeout(0.5)
    # 证书文件名对用户是有用的：万一要手动导入到 Firefox / 其他证书库，
    # 需要知道具体是哪个文件。路径太长，只打文件名。
    # 控制台只说用户能理解的：接了哪些站点、已就绪。
    # 证书文件名、监听地址这类参数只进文件日志。
    log.debug('[serve] 服务器证书：%s', chain_path)
    groups = config.domain_groups(cfg.proxy_domains)
    log.info('接管域名（%d 个域名族）：', len(groups))
    for parent, members in groups:
        if len(members) > 1:
            log.info('  %s 及 %d 个子域', parent, len(members) - 1)
        else:
            log.info('  %s', parent)
    log.debug('[serve] 正在监听：%s:%s', cfg.listen_host, cfg.listen_port)

    # ★ 预热必须比 on_ready 早启动：on_ready 里会打开浏览器，
    #   而浏览器要等 linux.do 预热好（wait_home_warmed）才真正开始加载。
    threading.Thread(target=_warm, args=(cfg, provider), name='warmup', daemon=True).start()

    if on_ready:
        on_ready(f'{cfg.listen_host}:{cfg.listen_port}')

    stopping = threading.Event()

    def _on_ctrl(event: int) -> bool:
        if event in (CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN):
            log.info('正在停止…')
            config.milestone(1, 2, '停止(关窗)：清理', event=event)

            # ★★ 顺序至关重要：先清理，再通知主线程退出。
            #
            # 如果先 srv.close()，主线程会立即从 accept() 返回、serve() 结束、
            # 解释器开始关闭——此时 handler 所在线程可能在清理做完之前就被终止。
            # 实测现象：日志只打出 “on_close 被调用了”，后面就没了，
            # hosts 没还原，下次双击反而弹“加速已关闭”。
            if on_close is not None:
                try:
                    on_close()
                except Exception as e:  # noqa: BLE001
                    log.debug('[serve] 关闭时清理失败：%s', e, exc_info=True)

            # 清理完成后再让主线程退出
            config.milestone(2, 2, '停止(关窗)：关闭监听')
            stopping.set()
            try:
                srv.close()  # 打断 accept
            except OSError:
                pass
            return True
        return False

    if not register_ctrl_handler(_on_ctrl):
        log.debug('[proxy] 未能注册控制台事件，退回 KeyboardInterrupt 兼容路径')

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
        # 兵底：清控制通道（历史 control.token / control.port 已不落盘，
        # cleanup_files 现为空实现）。正常情况下 handler 里的 on_close
        # 已清过（幂等）；这里覆盖「serve 因其他原因返回」的情况。
        instance.cleanup_files()
