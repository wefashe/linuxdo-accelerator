'''上游传输层 —— 真正「发出去」的那一层：建 TLS、（对 CF）塞 ECH、跑 HTTP/2。

【注意】本模块是**通用**的上游连接层，不只会用 ECH：
  - 有 ECH 配置时：塞进 ClientHello（linux.do 走这条，能对抗 SNI 阻断）
  - 没有 ECH 时：普通 TLS 握手，SNI 明文（GitHub 系走这条，只被 DNS 污染）
上层 proxy 会通过 ech_bytes 是否为 None 决定走哪条，本模块不关心原因。

════════════════════════════════════════════════════════════════════
【本模块在整条链路里的位置】
════════════════════════════════════════════════════════════════════

  浏览器 ──明文 HTTP──> proxy.py（本地代理）──> 【本模块】──加密──> Cloudflare

proxy.py 拿到的已经是解密后的普通 HTTP 请求（它用本地 CA 终结了 TLS）。
本模块要做的是：把这些请求重新加密发出去。对于支持 ECH 的站点
（如 linux.do），还能额外把真实域名藏起来，**不让运营商看出目标**。

════════════════════════════════════════════════════════════════════
【四个必须理解的概念】
════════════════════════════════════════════════════════════════════

① 为什么必须用 utls，不能用 Python 自带的 ssl？

   因为 ECH 这个功能只有 BoringSSL（Chrome 用的 TLS 库）实现了。
   CPython 的 ssl 模块、系统 curl、curl_cffi —— 全都不支持 ECH。
   utls 是 BoringSSL 的 Python 绑定，是目前唯一的选择。

② TLS 指纹是什么？为什么它也会被识别？

   不同 TLS 库握手时发的参数集合（支持的加密套件顺序、扩展顺序、
   椭圆曲线列表……）有一点点差别，形成类似指纹的特征。
   运营商会用来判断「这是个脚本还是真浏览器」，Cloudflare 也会。
   utls 的 set_fingerprint('chrome:stable') 就是让握手包看起来
   和真实 Chrome 一模一样。

③ HTTP/2 为什么是必需的？

   Cloudflare 的 Turnstile 人机验证会发现一个矛盾：
   「Your TLS handshake looks like Chrome, but you speak HTTP/1.1」
   —— 真浏览器从不用 h1 访问 CF 这种大站。这个矛盾会被判定为可疑，
   验证就被卡死。所以必须真的用 h2 说话。

④ 为什么要连接池/多路复用？

   建立一条 TLS + ECH 连接大约要 400ms（两次网络往返）。
   一个网页有几十个资源（JS/CSS/图片）。如果每个资源都重新握手，
   打开一个页面就要几十秒。
   HTTP/2 允许「在一条连接上同时跑多个请求」（多路复用），
   所以本模块维护一个连接池，尽量复用已握手的连接。

════════════════════════════════════════════════════════════════════
【与参考项目的一处刻意差异】
════════════════════════════════════════════════════════════════════
原项目对所有上游连接无条件关闭证书校验（NoCertificateVerification）。
那等于在当前这种网络环境里把会话交给任何中间人。
这里默认开启校验：ECH 生效时 CF 返回的是 linux.do 的真实证书，能正常通过。
校验失败反而是个报警——说明 ECH 没生效或被中间人插手了。
'''

from __future__ import annotations

import gzip
import http.client
import ipaddress
import json
import logging
import queue
import socket
import ssl
import threading
import time
import zlib
from collections.abc import Iterator
from concurrent.futures import (
    FIRST_COMPLETED,
    ThreadPoolExecutor,
    wait,
)
from concurrent.futures import (
    TimeoutError as FutureTimeout,
)
from dataclasses import dataclass, field

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.settings
import utls

import doh
from config import Config, is_github_host

log = logging.getLogger(__name__)

# 进程内 IP 缓存：固定同一时段的 CF 边缘节点。
# Turnstile 挑战的一串请求必须命中同一 edge（同一 ray），否则 token 被判无效；
# 而 CF DNS 是轮询的，每次解析可能返回不同顺序的 IP。
_ip_cache: dict[str, tuple[float, list[str]]] = {}
_IP_CACHE_TTL = 600  # 10 分钟

# 按 host 记住「上次 HTTP 验证通过」的最优 IP。
# ★ 为什么单独记：解析 + 测速 + 多次预检很贵（实测首次 2.5~6s），
#   而同一个域名在相当长一段时间内稳定可用同一个 IP。
# ★ 不设时间上限：只要该 IP 还能返回正常内容就一直用它，
#   真正访问失败时才重学。
_good_ip: dict[str, str] = {}

# 业务请求失败计数。
# ★ 为什么需要它：预检用 HEAD，而 HEAD 通不代表 GET 通。
#   实测有的 IP 预检 188ms 通过，真实 GET 却挂 20 秒。这种 IP
#   会一直被复用（预检每次都过），所以要在**真实请求**层面纠错。
# ★ 为什么连续 2 次才剔除：Discourse 的长轮询故意挂到超时，
#   一次超时就剔除会让这类站点每轮长轮询都重学（白花 1~3s）。
_biz_fail: dict[str, int] = {}

# ★ 全失败后的短暂冷却：网络全断时一次探测要 7~10 秒（两轮 × hard_cap）。
#   用户连续刷新（实测间隔 8~10 秒）会每次都白等一遍。
#   这里记住「上次全失败」，冷却期内的请求直接快速失败，不再跑完整探测。
#   10 秒的选择：实测手刷间隔多在 8~34 秒，能盖掉最短那部分，
#   又不至于在网络刚恢复时把人挡在外面太久。
#   ★ 成功建立会话时会立即清除，不会把好状态也卡住。
_FAIL_COOLDOWN = 10.0
_fail_until: dict[str, float] = {}

# 命中类日志限频：{key: 上次打印时间}，同一键 60s 内只记一条。
# ★ key 形如 'ip:linux.do' / 'pool:linux.do'。每条请求都会命中一次，
#   全打出来实测占日志 22%（原先 2MB 只能存 20 分钟）；异常 / 失败类日志不限频。
_hit_logged: dict[str, float] = {}


def _log_hit_later(key: str, msg: str, *args) -> None:
    now = time.time()
    if now - _hit_logged.get(key, 0.0) < 60:
        return
    _hit_logged[key] = now
    log.debug(msg, *args)


def _note_biz_fail(host: str, ip: str) -> None:
    '''真实请求失败时调用。同一 IP 连续两次失败才剔除学习记录。'''
    item = _good_ip.get(host)
    if not item or item != ip:
        # 失败的不是当前学习中的 IP（例如池里残留的旧会话）：不计也不剔。
        log.debug(
            '[learn] %s 的 %s 请求失败，但不是当前最优 IP（%s），不计数',
            host, ip, item or '无',
        )
        return
    n = _biz_fail.get(host, 0) + 1
    if n >= 2:
        _good_ip.pop(host, None)
        _biz_fail.pop(host, None)
        _ip_cache.pop(host, None)
        # ★ 必须把池里同 host 的会话也丢掉。只删学习记录不够：
        #   _pick_locked 仍会返回池里那条旧 IP 的会话，
        #   pool.get 直接命中就绕过了 _new 的重新学习与预检，
        #   下一次请求又打在这个刚被判定坏掉的 IP 上。
        _pool_drop_host(host)
        log.debug(
            '[learn] %s 的 %s 连续 %d 次真实请求失败，剔除并重学', host, ip, n
        )
    else:
        _biz_fail[host] = n
        log.debug('[learn] %s 的 %s 真实请求失败 %d 次（达 2 次则换 IP）', host, ip, n)


def _note_biz_ok(host: str) -> None:
    '''真实请求成功时调用：清零失败计数。'''
    prev = _biz_fail.pop(host, None)
    if prev:
        log.debug('[learn] %s 真实请求成功，失败计数 %d -> 0', host, prev)

# 每个域名一把锁：同域名的 DoH 查询只跑一次，后到的等前一个结果。
# 场景：预热线程和用户的首个请求几乎同时到达，不加锁会各查一次 DoH
# （实测重复一次 ~750ms）。
_ip_locks: dict[str, threading.Lock] = {}
_ip_locks_guard = threading.Lock()


def _ip_lock(host: str) -> threading.Lock:
    with _ip_locks_guard:
        return _ip_locks.setdefault(host, threading.Lock())

# 单个响应体的上限。上游已被证书校验，这里防的是异常/恶意的超大响应
# 把进程内存吃光（响应体是完整读进内存后再转发的）。
MAX_RESPONSE_BODY = 64 * 1024 * 1024

# h2 接收窗口。默认只有 65535 字节，而吞吐上限 ≈ 窗口 / RTT：
#   200ms 往返下就是 ~320KB/s——足以把「窗口太小」误判成「线路太慢」。
# 1MB 在同样 RTT 下给到 ~5MB/s，是实测最快线路（1430KB/s）的三倍余量，
# 同时把「已收但未确认」的缓存量压在每流 1MB——这是流式背压能成立的前提。
H2_STREAM_WINDOW = 1 << 20
# 整条连接的窗口。64 条流并发时，连接级窗口太小会让各流互相堵死。
H2_CONN_WINDOW = 1 << 24
# h2 未显式设置时的连接级默认窗口，放大时要减掉它算增量。
H2_DEFAULT_CONN_WINDOW = 65535


def apply_h2_windows(conn: h2.connection.H2Connection) -> None:
    '''把 h2 的接收窗口从默认 64KB 放大（两个连接方向共用这一份）。

    必须在 initiate_connection() 之后、第一次 data_to_send() 之前调用，
    这样新的 SETTINGS 才能和连接前言一起发出去。
    '''
    conn.update_settings({
        h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: H2_STREAM_WINDOW,
    })
    conn.increment_flow_control_window(H2_CONN_WINDOW - H2_DEFAULT_CONN_WINDOW)


@dataclass
class UpstreamResponse:
    '''上游（Cloudflare）返回的响应，已经解码成明文。

    注意 body 是**解压并解密后**的原始内容，可以直接发给浏览器。
    reason 是状态码对应的短语（如 200 → 'OK'），仅用于显示。
    '''

    status: int
    reason: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b''
    # 流式响应：非 None 时 body 为空，调用方应逐块消费这个迭代器。
    # 非流式时保持 None，行为与以前完全一致。
    body_iter: Iterator[bytes] | None = None

    def header(self, name: str) -> str | None:
        '''按名字取某个响应头（不区分大小写，HTTP 头名本来就不区分）。'''
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None


# 基础 SSLContext 缓存：load_default_certs() 要读系统证书库，实测 15ms/次。
# SSLContext 可跨连接复用（每次 wrap_socket 生成独立的 SSLSocket）。
_base_ctx_cache: dict[bool, utls.SSLContext] = {}


def _base_context(cfg: Config) -> utls.SSLContext:
    '''创建（并缓存）一个配置好指纹和证书策略的 TLS 上下文。

    每次调用都新建一个 utls.SSLContext 会很慢——因为 load_default_certs()
    要去读 Windows 的证书存储，实测 15ms。而 SSLContext 本身可以跨连接复用
    （wrap_socket 每次会生成独立的连接对象），所以缓存起来。

    返回值是「基础上下文」，还没有装载 ECH 配置。
    每条具体连接会再调用 set_ech_configs() 派生出一份带 ECH 的副本。
    '''
    cached = _base_ctx_cache.get(cfg.verify_upstream)
    if cached is not None:
        return cached

    ctx = utls.SSLContext()
    # 载入系统信任的根证书，后续才能校验 CF 发来的证书
    ctx.load_default_certs()
    # 让 TLS 握手包和最新版 Chrome 一致（对抗指纹识别）
    ctx.set_fingerprint('chrome:stable')
    # ALPN：告诉服务器我支持哪些应用层协议。
    # 列表顺序即优先级：优先 h2，服务器不支持时退回 http/1.1。
    ctx.set_alpn_protocols(['h2', 'http/1.1'])

    if cfg.verify_upstream:
        # check_hostname：证书上的域名必须和我们要连的域名一致
        ctx.check_hostname = True
        # CERT_REQUIRED：证书链必须能追到一个受信任的根证书
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    _base_ctx_cache[cfg.verify_upstream] = ctx
    return ctx


def resolve_ips(host: str, cfg: Config) -> list[str]:
    '''查域名的真实 IP（带进程内缓存）。

    【为什么要自己解析，而不是让系统去连？】
    因为系统 DNS 已经被污染，会把 linux.do 解析到假地址（如 108.160.x）。
    直接连那个假 IP 只会超时。所以必须自己用 DoH 问出真实地址。

    【为什么要缓存】
    Cloudflare 有很多个边缘节点，DNS 轮询会返回不同顺序的 IP。
    偏偏它的 Turnstile 人机验证要求：从开始到完成的一串请求必须
    打在同一台边缘节点上（同一个 ray id），否则判定 token 无效。
    缓存 10 分钟就能保证“这一小段时间内都连同一批 IP”，
    不会自己在挑战过程中把同一个会话打到不同节点上。
    '''
    now = time.time()
    cached = _ip_cache.get(host)
    if cached and now - cached[0] < _IP_CACHE_TTL:
        _log_hit_later(f'ip:{host}', 'IP 缓存命中 %s -> %s', host, cached[1])
        return cached[1]
    # 单飞：同域名同时只让一个线程查 DoH，其余等它的结果
    with _ip_lock(host):
        # 双检：等锁期间可能已经有线程把缓存写好了
        now = time.time()
        cached = _ip_cache.get(host)
        if cached and now - cached[0] < _IP_CACHE_TTL:
            _log_hit_later(f'ip:{host}', 'IP 缓存命中 %s -> %s', host, cached[1])
            return cached[1]
        ips = _resolve_ips_fresh(host, cfg)
        if ips:
            _ip_cache[host] = (time.time(), ips)
        return ips


def _resolve_ips_fresh(
    host: str, cfg: Config
) -> list[str]:
    '''多源解析：GitHub 域名三方并行取候选，其他域名走 DoH。

    【GitHub 域名：三方平等，合并后统一测速】
      ① DoH 多端点并发（1~3 个不同类型的 IP）
      ② GitHub 官方 meta API（权威段，有速率限制）
      ③ 内置段表（写死，零网络依赖）
      三者**没有优先或兜底的关系**，只是三个独立来源，
      并行取回后合并去重，再统一测速排序，谁快用谁。
      任一方挂掉不影响其他两方（各自 try 包住）。

    【为什么其他域名不这么做？】
      linux.do / idcflare.com 目前已经很好：实测多端点合并会引入
      国内 DoH 返回的污染 IP（如 104.244.46.5、128.242.245.43），
      测速虽能排到最后，但没必要冒这个风险。所以它们保持原行为：
      只问第一个可用端点，不排序、不预检。
    '''
    ips: list[str] = []
    # 本机监听地址不能当上游候选：hosts 生效后系统 DNS 会返回
    # 127.211.73.84（就是本代理自己），连过去会变成自我连接。
    local_ips = {cfg.listen_host, cfg.hosts_target}

    def _add(items) -> None:
        for ip in items:
            if ip in local_ips or ip in ips:
                continue
            ips.append(ip)

    t_a = time.time()
    # 是否 GitHub 域名：决定要不要上 meta / 内置段表这两个额外候选源。
    # ★ linux.do / idcflare.com 走原路径，只查 DoH（不排序也不预检？
    #   不——排序和预检现在对所有域名做，见下方）
    if is_github_domain(host) and not _is_fastly_only(host):
        # ★ 三方并行取候选，没有先后优先级：
        #   ① DoH 多端点  ② meta API  ③ 内置段表
        #   并行的好处：meta 可能因限流/网络受没几秒，不应该拖住其他两方。
        #
        # ★ 总预算 = meta 超时 + 0.3s 余量（默认 1.8s）：
        #   meta 内部已有自己的 deadline，外层只需给点调度余量。
        #   之前硬编码 2.5s，下调 meta 超时后整体还是慢。
        pool = ThreadPoolExecutor(max_workers=2)
        # ★ 三方全上，但段表按域名分组（见 _github_seed_ips）：
        #   GitHub 自有段对所有 GitHub 域名都适用；Copilot 的 Azure 段
        #   只发给真正由它服务的域名。原来「不分组、让预检筛掉」的做法
        #   在 _probe 把 3xx 判健康的前提下不成立——实测 Azure 节点对
        #   render.githubusercontent.com 回 301，照样会被选中。
        #
        # ★ 内置段表**不走线程池**，而是同步算完再进：
        #   它是纯内存计算（实测单次 60 微秒），丢进线程池后在 CPU 饱和时
        #   （32 个探测线程 + bg-rank 同时在跑）会被 GIL 竞争饿死。
        #   实测日志里出现过「内置段表 取 github.com 候选超时（1.8s），跳过」
        #   → 候选池从 31 缩水到 17，同时那个域名的内置候选全丢。
        #   同步算只有微秒级开销，不拖慢任何东西。
        counts: dict[str, object] = {}
        before = len(ips)
        # ★ 必须包 try：同步调用虽然省掉了 GIL 竞争，但也丢掉了「单源失败
        #   不影响其他两方」的隔离。内置段表出错（如 ipaddress 抛意外异常）
        #   不能让 DoH / meta 的结果一起报废。
        try:
            _add(_github_seed_ips(host))
            counts['内置段表'] = len(ips) - before
        except Exception as e:  # noqa: BLE001
            counts['内置段表'] = type(e).__name__
            log.debug(
                '[sources] 内置段表 取 %s 候选失败: %s: %s',
                host, type(e).__name__, e,
            )

        sources = [
            ('DoH', pool.submit(doh.addresses, host, cfg.endpoints_for(host), multi=True)),
            ('meta', pool.submit(_github_meta_ips, cfg)),
        ]
        sources = tuple(sources)
        deadline = time.time() + cfg.github_meta_timeout + 0.3
        try:
            for name, fut in sources:
                remaining = max(0.1, deadline - time.time())
                try:
                    got = fut.result(timeout=remaining)
                    before = len(ips)
                    _add(got)
                    # 记“本次新增几个”，去重后可能比来源自己返回的少
                    counts[name] = len(ips) - before
                except FutureTimeout:
                    counts[name] = 'timeout'
                    log.debug(
                        '[sources] %s 取 %s 候选超时（总预算 %.1fs），跳过',
                        name, host, cfg.github_meta_timeout + 0.3,
                    )
                except Exception as e:  # noqa: BLE001  任一来源失败不影响其他两方
                    counts[name] = type(e).__name__
                    log.debug('[sources] %s 取 %s 候选失败: %s: %s', name, host, type(e).__name__, e)
        finally:
            for _, fut in sources:
                fut.cancel()
            # wait=False：超时后的后台线程不阻塞主流程（跑完自会结束）
            pool.shutdown(wait=False)
            # ★ 三方各自贡献了多少（去重后）。排查“为什么候选这么少”时先看这个。
            log.debug(
                '[sources] %s 三方贡献: DoH=%s meta=%s 内置=%s -> 合计 %d 个候选',
                host,
                counts.get('DoH', '?'),
                counts.get('meta', '?'),
                counts.get('内置段表', '?'),
                len(ips),
            )
    else:
        # ★ raw 与普通域名都走这里：只问 DoH。
        #   raw 在 Fastly 段，meta / 内置段表给的是 GitHub 自有段与 Azure 段，
        #   那些 IP 对 raw 一律回 301 空响应（实测 20.6.7.17）。
        if _is_fastly_only(host):
            log.debug(
                '[resolve] %s 是 Fastly 域名，只用 DoH 取候选（跳过 meta/段表）', host
            )
        try:
            _add(doh.addresses(host, cfg.endpoints_for(host)))
        except (RuntimeError, OSError, ValueError) as e:
            log.debug('[doh] A 记录解析 %s 失败: %s', host, e)

    # ② 不再单独查 HTTPS RR 的 ipv4hint。
    #    EchProvider 为了拿 ECH 配置已经查过同一条 RR（结果缓存 1 小时），
    #    这里再查一次是纯重复：实测 linux.do 一次 RR 约 615ms，
    #    和 A 记录（约 684ms）串起来占掉冷启动的近一半。
    #    A 记录通常给 2 个候选，不够时下面用系统 DNS 兜底。
    t_sys = time.time()
    # ③ 候选不够时用系统 DNS 补（可能被污染，但只是额外候选，通不了会被跳过）
    if len(ips) < 2:
        try:
            infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            _add([str(i[4][0]) for i in infos])
        except OSError as e:
            log.debug('[dns] 系统 DNS 解析 %s 失败: %s', host, e)

    t_end = time.time()
    # [perf] 各阶段耗时：定位冷启动到底慢在哪一段
    log.debug(
        '[perf] 解析 %s A=%.0fms sys=%.0fms total=%.0fms -> %s',
        host,
        (t_sys - t_a) * 1000,
        (t_end - t_sys) * 1000,
        (t_end - t_a) * 1000,
        ips,
    )
    # ★ 先测速排序，再按上限截断。
    #   反过来的话风险很大：三方加入顺序是 DoH → meta → 内置段表，
    #   若 meta 一次贡献满 16 个（GitHub 自有 IP，实测 240~1200ms），
    #   内置段表里那批 45~70ms 的 Azure IP 会被直接截掉——正好把最快的扔了。
    #   全并发测速的耗时与候选数基本无关（总预算 rank_timeout 封顶），
    #   所以先排序不会更慢。
    # ★ 测速排序对**所有域名**生效：一个域名可能返回多个 IP，
    #   快的那个未必排在前面，而用户体感全看这个。
    #   （三方取候选仍然只对 GitHub 做——meta / 内置段表对别的站点无意义。）
    if len(ips) > 1:
        t_rank = time.time()
        ips = _rank_ips(ips, timeout=cfg.rank_timeout)
        log.debug(
            '[perf] 测速排序 %s %.0fms -> %s',
            host, (time.time() - t_rank) * 1000, ips,
        )
    if len(ips) > cfg.max_candidates:
        log.debug(
            '[rank] %s 排序后保留最快 %d 个（原 %d 个）',
            host, cfg.max_candidates, len(ips),
        )
        ips = ips[: cfg.max_candidates]
    return ips


def _rank_ips(ips: list[str], port: int = 443, timeout: float = 1.5) -> list[str]:
    '''全并发测 TCP 建连耗时，按升序返回；连不通的排最后但不丢弃。

    ★ 为什么必须“全并发 + 总预算”：
      以前用 8 个 worker + pool.map，24 个候选要分 3 批，
      最坏 3×1.5=4.5 秒，而且必须等齐才能排序。
      现在把所有候选一次性全发出去（上限 32），到点就停止等待，
      没测完的按不可用处理——总耗时 ≈ 最慢的那个，而不是“批数×超时”。

    为什么要排序：多端点合并后候选 IP 的可达性差异极大。
    实测最快 60ms、最慢直接超时；被污染的 IP 往往在 TCP 阶段就失败
    （例如 linux.do 经国内 DoH 解析出的 108.160.169.37 完全不通）。
    先连快的能明显缩短首字节时间。

    timeout 只用于排序参考，不判定可用性——真正的取舍在 open_tls 里。
    '''
    if len(ips) <= 1:
        return ips[:]

    def probe(ip: str) -> tuple[str, float]:
        t0 = time.time()
        try:
            socket.create_connection((ip, port), timeout).close()
            return ip, time.time() - t0
        except OSError:
            return ip, float('inf')

    lat: dict[str, float] = {}
    # 每个候选一个线程，一次性全部发出去（线程只做一次 connect，开销可忽略）
    pool = ThreadPoolExecutor(max_workers=min(len(ips), 32))
    futures = {pool.submit(probe, ip): ip for ip in ips}
    # 总预算 = 单个超时 + 0.5s 余量：到点就不再等，未完成的按不可用算
    deadline = time.time() + timeout + 0.5
    try:
        while futures and time.time() < deadline:
            done, _ = wait(
                list(futures), timeout=max(0.01, deadline - time.time()),
                return_when=FIRST_COMPLETED,
            )
            for fut in done:
                ip = futures.pop(fut)
                try:
                    # 注意单位：probe 返回的是**秒**（time.time() 差值），
                    # 日志里才乘 1000 转毫秒。变量名就用 sec 避免误导。
                    got, sec = fut.result(timeout=0)
                    lat[got] = sec
                except Exception:  # noqa: BLE001  单个探测异常按不可用算
                    lat[ip] = float('inf')
    finally:
        for fut in futures:
            fut.cancel()
        # wait=False：超时后仍在天上飞的 connect 不阻塞主流程
        pool.shutdown(wait=False)

    # 没测完的（超预算）一律排在最后
    for ip in ips:
        lat.setdefault(ip, float('inf'))

    ordered = sorted(lat.items(), key=lambda kv: kv[1])
    # ★ 明细写文件：优化时最想知道“哪些候选快、哪些直接超时”。
    #   实测从这里能看出某个 Azure 段整段死掉、或某个段特别快。
    # ★ 明细串是实参，log.debug 关着也会白拼一遍（10~30 个 IP 的 join +
    #   格式化），所以先问级别再拼。文中同类写法均同此理。
    if log.isEnabledFor(logging.DEBUG):
        log.debug(
            '[rank] 延迟明细 %d 个: %s',
            len(ordered),
            ', '.join(
                '%s=%s' % (ip, '超时' if sec == float('inf') else '%.0fms' % (sec * 1000))
                for ip, sec in ordered
            ),
        )
    return [ip for ip, _ in ordered]


# ── GitHub 候选 IP：三方来源，互为兜底 ──────────────────────
#   ① DoH 多端点合并（通用，1~3 个不同类型的 IP）
#   ② meta API（官方权威段，带缓存，受速率限制）
#   ③ 内置段表（写死，无网络依赖，永远可用）

# GitHub 相关域名的判定（is_github_domain / is_github_host）集中在 config 里：
# 端点选择（endpoints_for）和 transport 的取候选策略必须用同一套判定，
# 否则两边不一致会又出现“一个地方当 GitHub、另一个地方不当”的 bug。
# 这里只保留 IP 段相关的常量。

# github.com 网页用：GitHub 自有段。
# ★ 实测 h2 GET / 返回 200（延迟 200~800ms，亚洲线路不同）。
_GITHUB_WEB_RANGES = (
    '140.82.112.0/20',
    '143.55.64.0/20',
    '192.30.252.0/22',
)

# GitHub Copilot 专用：Azure 段。
# ★ 它们延迟低（45~100ms），但**实测对 github.com 首页返回 400**——
#   是 Copilot 的专用入口，不服务普通网页。
#   只能给 api.githubcopilot.com / copilot-proxy 这类域名用。
#   曾经把它们混入 github.com 的候选，排序后排第一，导致整站 400。
_GITHUB_COPILOT_RANGES = (
    '20.247.166.64/28',
    '20.6.7.16/28',
    '57.155.223.240/28',
    '135.235.149.144/28',
    '4.187.247.160/28',
    '4.186.157.192/28',
    '20.27.177.121/32',
    '20.205.243.169/32',
    '20.200.245.249/32',
    '4.237.22.41/32',
    '20.87.245.9/32',
    '20.233.83.153/32',
)

# 内置段表：自有段（网页）+ Azure 段（Copilot）。两类都进候选池，
# 合不适合由握手（证书匹配）和 h2 预检（400/5xx）筛掉。

# meta API 结果的进程内缓存（(时间戳, 候选 IP 列表)）
_github_meta_cache: tuple[float, list[str]] | None = None
# 上次失败的时间戳。失败也要缓存：31 个 GitHub 子域首次解析都会调它，
# 不缓存的话每个子域都要等一遍超时（实测单个 14 秒）。
_github_meta_failed_at: float = 0.0


def is_github_domain(host: str) -> bool:
    '''判断是否需要给这个域名补充 GitHub 候选 IP。

    公开函数：proxy 的预热也要用同一个判断，否则会走错路径。
    判定逻辑统一放在 config.is_github_host——端点选择和取候选策略
    必须用同一套判定，否则两边不一致会出现“假 GitHub 域名”。
    '''
    return is_github_host(host)


# 托管在 Fastly、不属于 GitHub 自有段的域名。
# ★ 这些域名不能用 meta API / 内置段表取候选：那两个来源只覆盖
#   140.82.x 与 Azure 段，拿到不服务该 host 的 IP 会返回 301 空响应，
#   而 _probe 又把 3xx 当健康，于是错误 IP 会被写进学习记录。
#   实测：raw 走三源时选中 20.6.7.17，拿到 301 + 0 字节。
# 托管在 Fastly 的域名（实测 2026-12，DoH 解析结果全部落在 185.199.108.0/22）。
# ★ 140.82.x 与 Azure 段对它们一律返回 301；部分节点证书还是匹配的
#   （GitHub 用通配证书），所以连证书校验都拦不住，只有 _probe 的 3xx
#   判据能拦，而它把 3xx 当健康。结果就是「图片 / 头像加载不出来」。
#
# ★ 用显式清单而不是 githubusercontent.com 后缀：同一个后缀下还有两个
#   例外必须留在三源里，否则候选池会从十几人缩到 DoH 给的 1~2 个：
#     render.githubusercontent.com        → 140.82.x（GitHub 自有段）
#     copilot-proxy.githubusercontent.com → 4.x（Azure，走 Copilot 段表）
_FASTLY_ONLY_HOSTS = frozenset({
    # githubusercontent.com 族（Fastly）
    'raw.githubusercontent.com',
    'avatars.githubusercontent.com',
    'camo.githubusercontent.com',
    'objects.githubusercontent.com',
    'media.githubusercontent.com',
    'user-images.githubusercontent.com',
    'private-user-images.githubusercontent.com',
    'desktop.githubusercontent.com',
    'cloud.githubusercontent.com',
    'gist.githubusercontent.com',
    'marketplace.githubusercontent.com',
    'github-registry-files.githubusercontent.com',
    'pkg-containers.githubusercontent.com',
})

# 该域及其所有子域都在 Fastly（github.githubassets.com 属于这里）。
_FASTLY_ONLY_SUFFIXES = (
    'githubassets.com',
    'githubstatus.com',
)


def _is_fastly_only(host: str) -> bool:
    '''该域名是否托管在 Fastly（只能靠 DoH 拿候选）。'''
    h = host.lower().rstrip('.')
    if h in _FASTLY_ONLY_HOSTS:
        return True
    return any(h == s or h.endswith('.' + s) for s in _FASTLY_ONLY_SUFFIXES)


# 必须依赖 ECH 的域名后缀。
# ★ 不能用「非 GitHub 且非 Fastly」反推：jsDelivr 镜像（raw 的转发目标）
#   也满足这个条件，但它没有 ECH 也能明文直连；误判会让镜像全部直接失败。
# 新增启用 ECH 的站点时，这里必须同步。
_ECH_REQUIRED_SUFFIXES = ('linux.do', 'idcflare.com')


def needs_ech(host: str) -> bool:
    '''该域名是否**必须**依赖 ECH 才能连上。

    只有 linux.do / idcflare 家族（Cloudflare + 启用 ECH）：它们的明文 SNI
    会被直接 RST。GitHub 系只是 DNS 污染、Fastly 托管的只走镜像、
    jsDelivr 镜像本身明文可直连，都不属于这一类。

    ★ 2026-12-06 新增：ECH 拿不到时用它决定「快速失败」还是「继续尝试」。
      对必须 ECH 的域名，拿不到配置时去跑明文握手只会白等两轮探测
      （实测每次 30~300ms 就被 RST，还附带 10s 冷却），不如直接报错等下次重取。
    '''
    h = host.lower().rstrip('.')
    return any(h == s or h.endswith('.' + s) for s in _ECH_REQUIRED_SUFFIXES)


def _sample_cidr(cidr: str, limit: int) -> list[str]:
    '''从一个网段里取样候选 IP。

    大段（前缀 <= 24，如 /20 的 4096 个）**跳 /24 取样**：
      每个 /24 取 .2 那一个（步长 256），/20 的 16 个 /24 全覆盖。
      ★ 旧实现是「只取第一个 /24 的 .3~.8」，已废弃（见下方注释）。
    小段（/28 及更小）取前 limit 个：
      实测可用率虽只有 12~18%，但命中的是 45~70ms 的 Azure 节点，值得多试几个。
    '''
    try:
        net = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        return []
    if net.prefixlen <= 24:
        base = int(net.network_address)
        # ★ 跳 /24 取样：以前 range(3, 3+limit) 只在**第一个** /24 里找，
        #   实测 143.55.64.0/20 里可用的地址在 143.55.70.x（TLS OK,
        #   CN=*.github.com, 延迟 335ms），隔着 1500 多个地址，
        #   采样窗口永远够不到——这正是 github.com 整站打不开的直接原因。
        #   现在每 256 个地址（一个 /24）取一个，/20 的 16 个 /24 全覆盖。
        stride = 256
        return [
            str(ipaddress.IPv4Address(base + 2 + i * stride))
            for i in range(limit)
            if ipaddress.IPv4Address(base + 2 + i * stride) in net
        ]
    return [str(ip) for ip in list(net)[:limit]]


# 真正由 Copilot 的 Azure 段服务的域名。
# ★ 实测（2026-12）：那些 Azure IP 对 github.com / api.github.com /
#   render.githubusercontent.com 一律回 301，而 _probe 把 3xx 当健康，
#   于是它们会被选中、页面或接口却拿不到内容。所以这一段只发给这里列出的域名。
# ★ api.githubcopilot.com 不在此列：它实际解析到 140.82.112.21（GitHub 自有段），
#   而且 is_github_host() 对它是 False，本来就只走 DoH。
_COPILOT_HOSTS = frozenset({
    'copilot-proxy.githubusercontent.com',
})


def _github_seed_ips(host: str, limit: int = 24) -> list[str]:
    '''用内置段表采候选 IP。不依赖网络，永远可用。

    ★ 按域名选段：GitHub 自有段（140.82.x）给所有 GitHub 域名；
      Copilot 的 Azure 段只给 _COPILOT_HOSTS 里的域名。
      原因见 _COPILOT_HOSTS 的注释——那批 IP 对普通 GitHub 域名不服务，
      而 _probe 的 3xx 判据拦不住它们。

    ★ 每个段均分采样，而不是“第一段采满就 break”：
      以前每段只采 2 个、前段吃满就停，结果 143.55 段只贡献了
      143.55.64.3/.4 两个死地址，段内真正可用的 143.55.70.x 从未进入候选池。
    '''
    ranges = _GITHUB_WEB_RANGES
    if host.lower() in _COPILOT_HOSTS:
        ranges = _GITHUB_WEB_RANGES + _GITHUB_COPILOT_RANGES
    per = max(2, limit // len(ranges))
    out: list[str] = []
    for cidr in ranges:
        got = _sample_cidr(cidr, per)
        log.debug('[seed] %s %s 采 %d 个: %s', host, cidr, len(got), got)
        out.extend(got)
    out = out[:limit]
    log.debug(
        '[seed] %s 内置段表共 %d 段 × 每段 %d 个 -> 出 %d 个候选',
        host, len(ranges), per, len(out),
    )
    return out


def _dechunk(data: bytes) -> bytes:
    '''解码 HTTP chunked 传输编码（GitHub API 用的就是它）。'''
    out = []
    while data:
        line, _, rest = data.partition(b'\r\n')
        try:
            size = int(line.split(b';')[0], 16)
        except ValueError:
            return b''.join(out) if out else data
        if size == 0:
            break
        out.append(rest[:size])
        data = rest[size + 2:]
    return b''.join(out)


def _https_get_json(ip: str, host: str, path: str, timeout: float) -> dict | None:
    '''用指定 IP + 正确 SNI 发一个 GET 并解析 JSON。

    不能用 urllib / http.client：它们会自己做系统 DNS 解析（已被污染），
    必须先经 DoH 拿到真实 IP，再用这个 IP 建 TLS、SNI 填真实域名。

    ★ timeout 是整个调用的**总预算**，不是单次 socket 操作的超时：
      socket 的 timeout 只约束“一次 connect / 一次 recv”，服务器慢速吐数据时
      多次 recv 累起来会远超 timeout（实测出现过 2 秒预算跑了 8 秒）。
      所以这里用 deadline 逐步收紧，到点立即放弃。
    '''
    deadline = time.time() + timeout

    def left() -> float:
        return deadline - time.time()

    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, 443), timeout)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=host)
        try:
            tls.settimeout(max(0.1, left()))
            tls.sendall(
                f'GET {path} HTTP/1.1\r\nHost: {host}\r\n'
                'User-Agent: linuxdo-accelerator\r\n'
                'Accept: application/vnd.github+json\r\n'
                'Connection: close\r\n\r\n'.encode()
            )
            data = b''
            while len(data) < 8_000_000:
                rest = left()
                if rest <= 0.05:
                    # 总预算用完：不再等剩下的字节，能解多少算多少
                    break
                tls.settimeout(rest)
                chunk = tls.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            try:
                tls.close()
            except OSError:
                pass
    finally:
        try:
            raw.close()
        except OSError:
            pass
    head, _, body = data.partition(b'\r\n\r\n')
    if b'chunked' in head.lower():
        body = _dechunk(body)
    try:
        return json.loads(body.decode('utf-8', 'replace'))
    except (ValueError, UnicodeDecodeError):
        # 响应不是合法 JSON（限流页的 HTML、被劫持的内容等）。
        # 返回 None 让调用方当“没拿到”处理，不要往上抛。
        return None


# meta API 后台抓取的实际预算（秒）。
# ★ 与 config.github_meta_timeout 的分工：
#     github_meta_timeout（1.5s）是「主流程愿意等它多久」——首屏不能为它买单；
#     这里是「后台线程自己最多跑多久」。
# ★ 为什么不能用 1.5s：实测 GET /meta 要 3.6s 才返回（body 里 91 个 web
#     段 + 26 个 api 段 + 111 个 git 段），1.5s 预算必然超时，于是 meta
#     恒为 0 贡献（日志里一直是 meta=0，只剩 DoH 和内置段表在撑）。
# ★ 现在主流程 1.8s 后照常跳过（ThreadPoolExecutor 的 cancel() 对已开跑的
#     任务无效），线程在后台跑完并写进缓存（TTL 24h），下一次解析直接命中。
_META_FETCH_BUDGET = 6.0


def _github_meta_ips(cfg: Config) -> list[str]:
    '''从 GitHub 官方 meta API 拉 IP 段并采样。

    ★ 这个接口有速率限制（匿名 60 次/小时/出口 IP），403 是常态不是异常。
      所以任何失败都静默返回 []。成功缓存 github_meta_ttl 秒；
      失败也缓存 10 分钟（_github_meta_failed_at），避免 31 个 GitHub
      子域每个首次解析都重新等一遍超时。

    ★ 整个过程（DoH 解析 + HTTP 拉取）共享一个 cfg.github_meta_timeout
      的 deadline，到点就放弃：meta 只是三方之一，拿不到也有 DoH 和
      内置段表顶着，绝不应该为了它把用户的首屏访问拖慢。
    '''
    global _github_meta_cache, _github_meta_failed_at
    now = time.time()
    if _github_meta_cache and now - _github_meta_cache[0] < cfg.github_meta_ttl:
        log.debug(
            '[meta] 命中缓存（%.0fs 前抓取，%d 个候选，TTL %.0fs）',
            now - _github_meta_cache[0], len(_github_meta_cache[1]),
            cfg.github_meta_ttl,
        )
        return _github_meta_cache[1]
    # 最近刚失败过：直接返回空，不再重试（交给内置段表顶上）
    if _github_meta_failed_at and now - _github_meta_failed_at < 600:
        log.debug(
            '[meta] %.0fs 前刚失败过，600s 内不再重试（交给 DoH/内置段表顶上）',
            now - _github_meta_failed_at,
        )
        return []
    if not cfg.github_meta_enabled:
        log.debug('[meta] 配置已禁用（github_meta_enabled=False）')
        return []

    # ★ 全局 deadline：后面每一步只能用它剩下的时间。
    #   用 _META_FETCH_BUDGET 而不是 cfg.github_meta_timeout，后者是主流程的
    #   等待上限（约 1.8s），拿它当抓取预算会让 /meta 永远超时。
    deadline = now + _META_FETCH_BUDGET

    try:
        addrs = doh.addresses(
            'api.github.com', cfg.endpoints_for('api.github.com'), want=2,
            total_timeout=max(0.3, deadline - time.time()),
        )
    except (RuntimeError, OSError, ValueError) as e:
        log.debug('[meta] 解析 api.github.com 失败（%s）', type(e).__name__)
        _github_meta_failed_at = now
        return []
    if not addrs:
        _github_meta_failed_at = now
        return []

    body: object = None
    for ip in addrs:
        remaining = deadline - time.time()
        if remaining < 0.3:
            log.debug('[meta] 预算用完（剩 %.2fs），不再尝试其他 IP', max(0.0, remaining))
            break
        try:
            body = _https_get_json(ip, 'api.github.com', '/meta', remaining)
            break
        except (OSError, ValueError, ssl.SSLError) as e:
            log.debug('[meta] 经 %s 获取失败（%s）', ip, type(e).__name__)

    if not isinstance(body, dict):
        _github_meta_failed_at = now
        return []
    if 'message' in body:
        # 403 限流时返回 {"message": "API rate limit exceeded..."}
        log.debug('[meta] 未返回段列表（%s）', str(body.get('message'))[:60])
        _github_meta_failed_at = now
        return []

    out: list[str] = []
    # ★ 只采 web/api/git 三个字段——它们都是 GitHub 自有段（140.82.x）。
    #   不采 copilot：那是 Azure 段，实测对 github.com 首页返回 400，
    #   混进来会排序到最前面，导致整站打不开。
    n_ranges = 0
    for key in ('web', 'api', 'git'):
        ranges = body.get(key)
        if not isinstance(ranges, list):
            continue
        for cidr in ranges:
            if isinstance(cidr, str) and ':' not in cidr:
                n_ranges += 1
                out.extend(_sample_cidr(cidr, 2))

    seen: set[str] = set()
    uniq: list[str] = []
    for ip in out:
        if ip not in seen:
            seen.add(ip)
            uniq.append(ip)
    raw_n, uniq_n = len(out), len(uniq)
    uniq = uniq[: cfg.github_meta_max]

    _github_meta_cache = (now, uniq)
    log.debug(
        '[meta] 采出 %d 个候选（web/api/git 共 %d 段，采样 %d 条去重后 %d 条，上限 %d）',
        len(uniq), n_ranges, raw_n, uniq_n, cfg.github_meta_max,
    )
    return uniq


def open_tls(
    host: str,
    cfg: Config,
    ech_bytes: bytes | None,
    port: int = 443,
    skip: set[str] | None = None,
    only_ip: str | None = None,
) -> tuple[ssl.SSLSocket, str, utls.SSLContext]:
    '''建立一条带 ECH 的 TLS 连接。返回 (已握手的 socket, 实际连的 IP, context)。

    完整流程：
      DoH 解 IP  →  TCP 连接  →  带 ECH 的 TLS 握手

    【为什么每个 IP 都要试一遍】
    CF 一个域名下有多个边缘 IP，可能某些当前不可达（被单独干扰/下线）。
    全部失败后还清一次 IP 缓存重试——因为缓存的地址可能已经过期。

    skip：已经在上层验证失败过的 IP（例如 h2 预检超时），本轮直接跳过，
    不再浪费一次 TCP+TLS 握手去重复确认。

    only_ip：只试这一个 IP（用于复用“上次学到的可用 IP”）。
    指定它时不重解析、不清缓存——失败就失败，由调用方回去走完整流程。

    【★ 一个很容易踩的坑】
    utls 的 set_ech_configs() 不会修改原对象，而是**返回一个新的 context**。
    如果写成 ctx.set_ech_configs(x) 而不用返回值，ECH 会静静失效——
    不报错，只是握手时仅发一个 GREASE 占位，外层 SNI 仍然是 linux.do，
    结果直接被墙 RST。这个坑排查起来非常痛苦，一定记住要接住返回值。
    '''
    if ech_bytes:
        # 必须用返回值！见上面 docstring 的说明
        ctx = _base_context(cfg).set_ech_configs(ech_bytes)
    else:
        ctx = _base_context(cfg)
        # 没拿到 ECH 配置时仍然继续握手（明文 SNI）。
        # 对 GitHub 这类「只被 DNS 污染、SNI 没被封」的站点，这样就能通；
        # 对 linux.do 会被 RST——那就报错，由上层提示用户。
        log.debug('[ech] 无 ECH 配置，使用普通 TLS（外层 SNI 将是明文 %s）', host)

    last: Exception | None = None
    # 第一轮用缓存的 IP，全部失败后清缓存重新解析再试一次：
    # CF 边缘会轮换，缓存 10 分钟的旧 IP 若已下线，不清缓存会连续失败。
    for attempt in range(1 if only_ip else 2):
        t_resolve = time.time()
        ips = [only_ip] if only_ip else resolve_ips(host, cfg)
        t_resolved = time.time()
        if not ips:
            raise RuntimeError(f'无法解析 {host} 的地址')
        for ip in ips:
            if skip and ip in skip:
                continue
            raw: socket.socket | None = None
            try:
                # 第 1 步：TCP 三次握手。
                # ★ 用更短的 tcp_connect_timeout：实测失败的候选绝大多数
                #   卡在这一步（整段等满 3s），而能连上的中位只需 215ms。
                #   坏 IP 快速滚开，后面的候选才有机会。
                t_tcp = time.time()
                raw = socket.create_connection((ip, port), cfg.tcp_connect_timeout)
                t_connected = time.time()
                # 第 2 步的超时单独用 connect_timeout：TLS 有 3.3% 的成功
                # 握手需要 >1.5s（最大 6.6s），用 1.5s 会误杀它们。
                raw.settimeout(cfg.connect_timeout)

                # 第 2 步：TLS 握手。server_hostname 就是内层真实域名，
                # 由于带了 ECH，它会被加密后放进 ClientHello，
                # 外层只暴露 public_name（cloudflare-ech.com）。
                tls = ctx.wrap_socket(raw, server_hostname=host)
                t_handshaked = time.time()

                # 第 3 步：握手完成后把超时改宽。
                # 因为后面读响应可能遇到长轮询（服务器故意挂几十秒不回），
                # 继续用 10 秒的握手超时会把这类请求误杀。
                tls.settimeout(cfg.read_timeout)
                log.debug(
                    '[tls] 握手成功 %s:%d 外层SNI=%s ALPN=%s',
                    ip, port, host, tls.selected_alpn_protocol(),
                )
                # [perf] 建成一条新连接的三段耗时（解析命中缓存时会很小）
                log.debug(
                    '[perf] 握手 %s ip=%s 解析=%.0fms tcp=%.0fms tls=%.0fms',
                    host,
                    ip,
                    (t_resolved - t_resolve) * 1000,
                    (t_connected - t_tcp) * 1000,
                    (t_handshaked - t_connected) * 1000,
                )
                return tls, ip, ctx
            except (ssl.SSLError, OSError) as e:
                log.debug('[tls] 地址 %s 握手失败: %s: %s', ip, type(e).__name__, e)
                last = e
                # ★ 握手失败时 socket 不会自动关闭。
                # 不显式关就会每失败一次漏一个句柄，长时间跑会耗尽。
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
                continue
        if attempt == 0:
            _ip_cache.pop(host, None)
            log.debug('[cache] %s 的缓存 IP 均失败，清缓存后重新解析', host)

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
    '''一直读到 sep 出现，返回 (sep 之前的内容, sep 之后的剩余)。

    ★ 两个隐含契约：
      ① 返回的 rest 是「已经读进来但还没用的字节」，必须交给下一层，
         否则 keep-alive 上的后续响应会丢头。
      ② 连接提前关闭时不会抛错，而是返回已读到的部分——调用方要自己
         判断内容是否完整。
    limit（默认 1MB）是硬上限：防止异常/恶意上游发个几百 MB 的头把内存吃光。
    '''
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
    '''凑够 n 字节并返回它们。

    rest 是调用方手里已有的字节（通常带着上一段未消费的尾巴），
    先把它们算进去才不会重复读。
    ★ 连接提前关闭时返回的是**不足 n 的短数据**，不抛异常——调用方必须
      自己比对长度（否则会把截断的内容当完整响应转发出去）。
    '''
    buf = rest
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf += chunk
    return buf[:n]


def _decode_body(body: bytes, encoding: str | None) -> bytes | None:
    '''按 Content-Encoding 解压响应体。

    返回 None 表示「头里声明了编码，但数据解不开」——调用方必须把整条
    响应判为失败（502），而不是把半截压缩数据当成功内容回给浏览器
    （那会变成 200 + 前端解码错误，日志里什么都看不到）。
    返回 body 本身表示「没有编码」或「编码不认识/没装库」，原样透传。
    '''
    if not encoding:
        return body
    enc = encoding.lower()
    try:
        if enc == 'gzip':
            return gzip.decompress(body)
        if enc == 'deflate':
            try:
                return zlib.decompress(body)
            except zlib.error:
                # ★ 有些服务器发的是 raw deflate（无 zlib 头）。
                #   HTTP 对 deflate 的定义有歧义，两种都在现实中存在；
                #   不回退的话这类响应会被判成 502。
                return zlib.decompress(body, -zlib.MAX_WBITS)
        if enc == 'br':
            try:
                import brotli  # type: ignore[import-not-found]
            except ImportError:
                # 没装 brotli：没有解压能力，原样透传（浏览器自己会解）
                return body
            try:
                return brotli.decompress(body)
            except Exception:  # noqa: BLE001
                # brotli 的异常类型由扩展模块定义，不保证是 OSError
                return None
    except (OSError, zlib.error, EOFError):
        # EOFError：gzip 数据被截断时抛它而不是 OSError
        return None
    return body


def _header_val(headers: list[tuple[str, str]], name: str) -> str | None:
    '''按名字取头（不区分大小写）。

    HTTP 头名本来就是大小写不敏感的（Content-Length 与 content-length 等价），
    所以两边都转小写再比，不能直接用 ==。
    '''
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
    '''HTTP/1.1 请求路径（回退用）。

    什么时候会走到这里：h2 会话建不起来或已不可用（上游不支持 h2、
    或会话被对端关了）。正常的 CF 站点走 h2，这条路只当备胎，
    所以 connection 固定写 close（用完就丢，不复用）。
    '''
    try:
        # 指纹头：utls 按 chrome 指纹算出的默认请求头（含顺序）。
        # 用它们可以让 HTTP 层的头也像真 Chrome，而不是只有 TLS 指纹像。
        fp_headers = ctx.http_header_for_fingerprint()
    except (AttributeError, OSError):
        fp_headers = {}
    # HTTP/1.1 头名不区分大小写，统一成小写再合并，
    # 否则 'User-Agent' 与指纹自带的 'user-agent' 会重复发送两次
    h1_skip = ('host', 'content-length', 'connection', 'accept-encoding')
    hdrs: dict[str, str] = {k.lower(): v for k, v in fp_headers.items() if k.lower() not in h1_skip}
    hdrs.update({'host': url_host, 'connection': 'close', 'accept-encoding': 'identity'})
    if headers:
        for k, v in headers.items():
            kl = k.lower()
            if kl in h1_skip:
                continue
            hdrs[kl] = v
    if body is not None:
        hdrs['content-length'] = str(len(body))
    raw = f'{method} {path} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in hdrs.items()) + '\r\n'
    t0 = time.time()
    tls.sendall(raw.encode('latin-1') + (body or b''))

    head, rest = _read_until(tls, b'\r\n\r\n')
    t_head = time.time()
    lines = head.decode('latin-1').split('\r\n')
    if not lines or len(lines[0].split(' ', 2)) < 2:
        raise RuntimeError(f'非法响应行: {lines[:1]}')
    parts = lines[0].split(' ', 2)
    try:
        status = int(parts[1])
    except ValueError:
        # 状态码不是数字 → 响应行本身就不可信，直接报错而不是带着错值往下走
        raise RuntimeError(f'非法状态码: {lines[0]!r}') from None
    reason = parts[2] if len(parts) > 2 else ''
    resp_headers = []
    for line in lines[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            resp_headers.append((k.strip(), v.strip()))
    resp = UpstreamResponse(status=status, reason=reason, headers=resp_headers)

    te = resp.header('Transfer-Encoding')
    if te and 'chunked' in te.lower():
        chunks, buf, received = [], rest, len(rest)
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
            received += size
            if received > MAX_RESPONSE_BODY:
                raise RuntimeError(f'响应体超过上限 {MAX_RESPONSE_BODY} 字节')
            data = _read_exact(tls, buf, size + 2)
            chunks.append(data[:size])
            buf = data[size + 2 :]
        raw_body = b''.join(chunks)
    else:
        cl = resp.header('Content-Length')
        # 不用 isdigit() 判断：'²'.isdigit() 是 True，但 int('²') 会抛。
        # ★ need 用 -1 表示「没有可用的 Content-Length」：不能用 need > 0
        #   判断，否则 Content-Length: 0（204/304/HEAD 的常态）会掉进
        #   「读到连接关闭」分支，白等到 read_timeout 才失败。
        need = -1
        if cl:
            try:
                need = int(cl)
            except ValueError:
                need = -1
        if need >= 0:
            if need > MAX_RESPONSE_BODY:
                raise RuntimeError(f'响应体超过上限 {MAX_RESPONSE_BODY} 字节')
            raw_body = _read_exact(tls, rest, need)
        else:
            buf = rest
            while True:
                more = tls.recv(65536)
                if not more:
                    break
                buf += more
                if len(buf) > MAX_RESPONSE_BODY:
                    raise RuntimeError(f'响应体超过上限 {MAX_RESPONSE_BODY} 字节')
            raw_body = buf
    decoded = _decode_body(raw_body, resp.header('Content-Encoding'))
    if decoded is None:
        raise RuntimeError(
            '响应体解压失败（Content-Encoding=%s）' % resp.header('Content-Encoding')
        )
    resp.body = decoded
    if decoded is not raw_body:
        resp.headers = [(k, v) for k, v in resp.headers if k.lower() != 'content-encoding']
    # [perf] 首字节（响应头读完）与整条响应的耗时
    log.debug(
        '[perf] h1 %s %s ttfb=%.0fms total=%.0fms bytes=%d',
        url_host,
        path,
        (t_head - t0) * 1000,
        (time.time() - t0) * 1000,
        len(decoded),
    )
    return resp


class _Pending:
    '''一个进行中的 h2 请求（对应一条 stream）。'''

    __slots__ = (
        'done',
        'status',
        'headers',
        'body_parts',
        'size',
        'headers_at',
        'headers_ready',
        'queue',
        'ended',
        'stream',
        'error',
        'ack_pending',
    )

    def __init__(self, stream: bool = False) -> None:
        self.done = threading.Event()
        self.status = 0
        self.headers: list[tuple[str, str]] = []
        self.body_parts: list[bytes] = []
        self.size = 0  # 已收到的字节数，用于卡住异常巨大的响应
        self.headers_at = 0.0  # 收到响应头的时刻（算 TTFB 用）
        # 流式专用：响应头一到就 set，让 request 立刻返回迭代器，
        # 而不是等到整个 body 收完（那等于没做流式）。
        self.headers_ready = threading.Event()
        # 流式：读线程每收到一块就 put，消费者逐块 get。
        # ★ 队列本身可以无界，因为背压靠「取走才 ack」实现：未确认的数据受
        #   h2 接收窗口（H2_STREAM_WINDOW）约束，上游最多只能再推一窗，
        #   不会因为队列无界就把进程内存吃满。
        self.queue: queue.Queue = queue.Queue()
        # 已收到但尚未 ack 给上游的字节数（流式背压的记账位）。
        self.ack_pending = 0
        self.ended = False
        self.stream = stream
        self.error: Exception | None = None


def _build_h2_headers(
    ctx: utls.SSLContext,
    url_host: str,
    path: str,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
) -> list[tuple[str, str]]:
    '''拼出 h2 请求头：先让 utls 吐出 Chrome 指纹头，再用真实请求头覆盖。'''
    try:
        fp_headers = ctx.http_header_for_fingerprint()
    except (AttributeError, OSError):
        fp_headers = {}
    skip = ('host', 'content-length', 'connection', 'accept-encoding', 'transfer-encoding')
    hdrs = {k.lower(): v for k, v in fp_headers.items() if k.lower() not in skip}
    # 让上游压缩：带宽是瓶颈（实测 ~90KB/s），压缩后传输量能降到 1/3。
    # 压缩字节直接流式透传，浏览器自己解压，代理不做解码。
    hdrs['accept-encoding'] = 'gzip, deflate'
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
    return pseudo + list(hdrs.items())


class _H2Session:
    '''一条已经握好手的 h2 连接，上面可以同时跑很多个请求。

    ══════════════════════════════════════════════════════════════
    【HTTP/2 与 HTTP/1.1 的根本区别】
    ══════════════════════════════════════════════════════════════
    HTTP/1.1：一条连接同一时刻只能处理一个请求，第二个要等第一个完成。
    HTTP/2  ：一条连接里可以并行跑多条“流”(stream)，互不阻塞。

    打个比方：
      h1 = 一条单车道，车只能一辆一辆过
      h2 = 一条多车道高速，一次可以并行跑 64 辆车

    ══════════════════════════════════════════════════════════════
    【为什么要自己实现，而不是用现成的库？】
    ══════════════════════════════════════════════════════════════
    因为这条连接是 utls（BoringSSL）建出来的，不是普通 socket。
    现成的 HTTP 客户端库（requests/httpx）接不上去，
    所以我们用 h2 这个库自己管帧，自己收发。

    ══════════════════════════════════════════════════════════════
    【并发模型（本文件最复杂的部分）】
    ══════════════════════════════════════════════════════════════

        发起请求的线程（可能很多个）
              │  ① 分配 stream 号，登记到 _pending
              │  ② 把请求帧写进 socket
              │  ③ 阻塞等自己的 Event（不动 socket）
              ↓
        一条专用读线程（_read_loop）
              │  唯一一个 recv 的人
              │  收到数据 → 解码成事件 → 按 stream 号分发给等待者
              ↓
        唤醒对应请求的 Event

    关键点：**只能有一个线程读 socket**。
    如果多个线程各自 recv，收到的数据会互相抢，帧就拆不开了。

    为什么要两个锁？
      _state_lock → 保护 h2 连接对象和 _pending 表（结构性数据）
      _send_lock  → 保护 socket 写。因为 socket.sendall 在多线程下
                    可能交错字节，把 h2 帧拆碎。两个锁分开可以避免
                    “写的时候把整个连接状态锁住”，减少等待。
    '''

    # 一条连接最多并行多少条流。超过就新建一条连接。
    MAX_STREAMS = 64
    # 空闲多久后就回收（秒）。读线程本身不会因空闲断开连接，
    # 由连接池根据这个值主动清理，避免白占 socket。
    #
    # ★ 从 120s 提到 3600s（1 小时）：建立一条 h2 会话要付
    #   DoH 解析 + TCP + TLS + 预检，实测 2~6 秒，而用户浏览时
    #   两次点击之间停一两分钟是常态——原来的 120s 会把连接白白扔掉，
    #   下次访问又得重新握手。改成 1 小时后，同域名在一小时内再次访问
    #   直接复用，只有连接真的断了（recv 返回空/异常 → _closed）才换。
    # 仍保留上限的原因：Cloudflare 自己会关空闲连接，若上游静默断连
    #   而我们没及时收到 FIN（NAT 超时/中间设备丢表），1 小时后清掉它
    #   比无限期拿着一个可能已死的连接更安全。
    IDLE_TIMEOUT = 3600.0

    def __init__(
        self, host: str, tls: ssl.SSLSocket, ip: str, ctx: utls.SSLContext, ech_ok: bool
    ) -> None:
        self.host = host
        self.tls = tls        # 已经握手的 TLS 连接
        self.ip = ip          # 实际连的 IP（日志用）
        self.ctx = ctx        # 带 ECH 的上下文（拼请求头时需要它拿指纹头）
        self.ech_ok = ech_ok  # ECH 是否真的生效（日志用）

        # h2 连接对象：负责把“请求”编码成二进制帧、把收到的帧解码成事件
        self.conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8')
        )

        self._state_lock = threading.Lock()  # 保护 conn 与 _pending
        self._send_lock = threading.Lock()   # 串行化 socket 写
        # 还没有完成的请求：{stream_id: _Pending}
        self._pending: dict[int, _Pending] = {}
        self._closed = False
        self.last_used = time.time()
        # 对端发来 WINDOW_UPDATE 时由读线程 set，供 _send_body 等窗口用。
        # 与 _state_lock 配合：clear 和 set 都在锁内，避免漏掉通知。
        self._window_event = threading.Event()

        # 发客户端连接前言（h2 规定第一步要先发一个 SETTINGS 帧）
        self.conn.initiate_connection()
        # ★ 把接收窗口从默认 64KB 放大（见 H2_STREAM_WINDOW 的说明）。
        #   位置必须在 initiate 之后、data_to_send 之前，新的 SETTINGS
        #   才能跟连接前言一起发出去。
        apply_h2_windows(self.conn)
        self._send(self.conn.data_to_send())

        # 启动唯一的读线程。daemon=True：主程序退出时不用专门去等它。
        threading.Thread(target=self._read_loop, name=f'h2-{host}', daemon=True).start()

    @property
    def inflight(self) -> int:
        '''当前有多少个请求正在这条连接上跑。'''
        return len(self._pending)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def usable(self) -> bool:
        '''还能不能拿来发新请求。

        三个条件同时满足才行：没关、没满流、没空闲太久。
        '''
        return (
            not self._closed
            and len(self._pending) < self.MAX_STREAMS
            and (time.time() - self.last_used) < self.IDLE_TIMEOUT
        )

    def _send(self, data: bytes) -> None:
        '''把要发送的帧写进 socket。

        ★ 必须加 _send_lock：如果两个线程同时 sendall，
        内核可能把两次写入的字节交错，h2 帧就报废了。
        '''
        if not data:
            return  # h2 库在没东西可发时会返回空 bytes
        with self._send_lock:
            self.tls.sendall(data)

    def _shutdown_locked(self) -> list[_Pending]:
        '''假定已持有 _state_lock；返回需要唤醒的请求。'''
        if self._closed:
            return []
        self._closed = True
        pending = list(self._pending.values())
        self._pending.clear()
        return pending

    def _shutdown(self, reason: str) -> None:
        with self._state_lock:
            was_closed = self._closed
            pending = self._shutdown_locked()
        if not was_closed:
            # ★ 连接为什么关，是排查「连接短命 / 频繁重握手」最关键的一条。
            #   常见 reason：对端关闭 / 收到 GOAWAY / 读写失败 / 协议错误 /
            #   未预期错误 / 主动关闭。
            log.debug(
                '[h2] %s 连接关闭（%s），影响 %d 个进行中的请求',
                self.host, reason, len(pending),
            )
        for p in pending:
            p.error = ConnectionError(f'上游连接已断开: {reason}')
            p.headers_ready.set()
            if p.stream:
                p.ended = True
                p.queue.put(p.error)
                p.queue.put(None)
            p.done.set()
        try:
            self.tls.close()
        except OSError:
            pass

    def close(self) -> None:
        self._shutdown('主动关闭')

    def _dispatch(self, ev: object) -> None:
        '''处理一个 h2 事件（调用时已持有 _state_lock）。

        ★ 这个函数在**读线程**里跑。这里的任何未捕获异常都会直接
        从 _read_loop 里冒出去、把整条连接的读线程杀死——
        后果是同一条连接上所有等待中的请求只能干等超时。
        所以下面解析状态码时必须自己处理坏数据。
        '''
        p = self._pending.get(getattr(ev, 'stream_id', -1))
        if isinstance(ev, h2.events.ResponseReceived):
            if p is not None:
                if not p.headers_at:
                    p.headers_at = time.time()
                for name, value in ev.headers:
                    nm = name.decode('latin-1') if isinstance(name, bytes) else str(name)
                    val = value.decode('latin-1') if isinstance(value, bytes) else str(value)
                    if nm == ':status':
                        try:
                            p.status = int(val)
                        except ValueError:
                            # 服务端（或中间的古怪代理）发了非数字状态码。
                            # 不能让它把读线程弄崩，只把这个请求判为失败。
                            self._pending.pop(ev.stream_id, None)
                            p.error = ConnectionError(f'非法的 HTTP 状态码: {val!r}')
                            p.headers_ready.set()
                            p.done.set()
                    else:
                        p.headers.append((nm, val))
                if p.status:
                    p.headers_ready.set()
        elif isinstance(ev, h2.events.DataReceived):
            if p is not None:
                p.size += len(ev.data)
                if p.size > MAX_RESPONSE_BODY:
                    # 超过上限：放弃这条响应，但必须继续 ack，
                    # 否则流控窗口不释放，同一连接上后续请求会卡死。
                    self._pending.pop(ev.stream_id, None)
                    p.error = ConnectionError(
                        f'响应体超过上限 {MAX_RESPONSE_BODY} 字节'
                    )
                    if p.stream:
                        p.ended = True
                        p.queue.put(p.error)
                        p.queue.put(None)
                    p.done.set()
                    try:
                        self.conn.reset_stream(ev.stream_id)
                    except (h2.exceptions.H2Error, KeyError):
                        pass
                    self._acknowledge(ev.flow_controlled_length, ev.stream_id)
                elif p.stream:
                    # ★ 背压：这里**不** ack，窗口等消费端真正取走这块数据
                    #   后才由 _iter_body → _ack_data 补还。
                    #   原来的「收到即 ack」会让上游按自己的节奏把整份响应灌进
                    #   队列，慢客户端 + 大文件时内存直接失控。
                    p.queue.put(ev.data)
                    p.ack_pending += ev.flow_controlled_length
                else:
                    # 非流式：本来就要收齐才返回，按旧行为立即归还窗口。
                    p.body_parts.append(ev.data)
                    self._acknowledge(ev.flow_controlled_length, ev.stream_id)
            else:
                # 没有等待者（已超时 / 已撤销 / 已超上限）：窗口仍然要还，
                # 否则同一连接上其余请求会因为没窗口而卡死。
                self._acknowledge(ev.flow_controlled_length, ev.stream_id)
        elif isinstance(ev, h2.events.StreamEnded):
            if p is not None:
                self._pending.pop(ev.stream_id, None)
                p.ended = True
                if p.stream:
                    p.queue.put(None)
                p.done.set()
        elif isinstance(ev, h2.events.StreamReset):
            if p is not None:
                self._pending.pop(ev.stream_id, None)
                p.error = ConnectionError(f'流被重置: {ev.error_code}')
                p.headers_ready.set()
                if p.stream:
                    p.ended = True
                    p.queue.put(p.error)
                    p.queue.put(None)
                p.done.set()
        elif isinstance(ev, h2.events.WindowUpdated):
            # 发送窗口变大：唤醒可能在等窗口的 _send_body
            self._window_event.set()

    def _acknowledge(self, n: int, sid: int) -> None:
        '''把 n 字节接收窗口还给上游（调用时须持 _state_lock）。'''
        if n <= 0:
            return
        try:
            self.conn.acknowledge_received_data(n, sid)
        except (h2.exceptions.H2Error, KeyError):
            pass

    def _ack_data(self, pending: _Pending, sid: int, n: int) -> None:
        '''消费端取走数据后，把对应窗口还给上游（流式背压的释放端）。

        调用方是消费线程（proxy 的转发 worker），不持有 _state_lock，
        所以这里自己取锁。与 _send_body 一样：锁内只改 h2 状态并取出待发
        字节，真正的 socket 写在锁外，避免锁序反转。
        '''
        if n <= 0:
            return
        with self._state_lock:
            if self._closed:
                return
            # 按 flow_controlled_length 记账：上游给帧加 padding 时
            # min() 保证不会 ack 超出实际收到的量。
            n = min(n, pending.ack_pending)
            if n <= 0:
                return
            # 残余差额（padding 之类）攒到很小就一并还掉，
            # 否则它会让窗口单调变小，长流最终自己把自己卡死。
            if pending.ack_pending - n < 1024:
                n = pending.ack_pending
            pending.ack_pending -= n
            self._acknowledge(n, sid)
            out = self.conn.data_to_send()
        if out:
            self._send(out)

    def _read_loop(self) -> None:
        reason = '未知原因'
        try:
            while True:
                try:
                    data = self.tls.recv(65535)
                except TimeoutError:
                    # 空闲超时，不是错误：h2 连接可以长时间没数据。
                    # 如果当成错误关闭，池里的连接每隔 read_timeout 就全废，
                    # 用户闲置一分钟后每次开页都要重新握手。
                    continue
                if not data:
                    reason = '对端关闭'
                    break
                with self._state_lock:
                    if self._closed:
                        return
                    events = self.conn.receive_data(data)
                    goaway = False
                    for ev in events:
                        if isinstance(ev, h2.events.ConnectionTerminated):
                            goaway = True
                        else:
                            self._dispatch(ev)
                    out = self.conn.data_to_send()
                if goaway:
                    reason = '收到 GOAWAY'
                    break
                self._send(out)
        except (OSError, ssl.SSLError) as e:
            reason = f'读写失败 {type(e).__name__}: {e}'
        except h2.exceptions.H2Error as e:
            reason = f'协议错误: {e}'
        except Exception as e:  # noqa: BLE001
            # 兵底：后台线程的未捕获异常会被 threading.excepthook 打到
            # 用户控制台，而这里已经没法把连接恢复。记下来后照常关闭。
            reason = f'未预期错误: {type(e).__name__}: {e}'
            log.debug('[h2] 读线程异常：%s', e, exc_info=True)
        finally:
            # ★ 必须放在 finally：如果 _dispatch 抛了上面两个 except 之外的
            #   异常，这里不执行的话读线程会直接死，而流式消费者的
            #   queue.get() 没有超时，会永久卡住（worker 泄漏）。
            #   _shutdown 自身对 _closed 幂等，重复调用安全。
            self._shutdown(reason)

    def _send_body(self, sid: int, body: bytes, timeout: float) -> None:
        '''把请求体按发送窗口切帧发出去（调用前请求头已发出）。

        ★ 为什么不能一口气 send_data：
          h2 的发送窗口初始只有 65535 字节（连接级与流级共享），
          超出窗口的 send_data 会抛 FlowControlError。对端发来
          WINDOW_UPDATE 才会变大，所以窗口用尽时必须释放锁去等。

        ★ 为什么 clear() 必须在锁内：
          读线程的 set() 也在锁内，两者用同一把锁才能保证
          「清完等待」不会把已经到来的通知漏掉。
        '''
        pos = 0
        total = len(body)
        deadline = time.time() + timeout
        while pos < total:
            with self._state_lock:
                if self._closed:
                    raise ConnectionError('连接已关闭')
                try:
                    window = self.conn.local_flow_control_window(sid)
                except (h2.exceptions.H2Error, KeyError) as e:
                    raise ConnectionError(f'取发送窗口失败: {e}') from None
                if window > 0:
                    size = min(window, self.conn.max_outbound_frame_size)
                    chunk = body[pos : pos + size]
                    self.conn.send_data(
                        sid, chunk, end_stream=(pos + len(chunk) >= total)
                    )
                    pos += len(chunk)
                    out = self.conn.data_to_send()
                else:
                    self._window_event.clear()
                    out = b''
            if out:
                self._send(out)
                continue
            if time.time() > deadline:
                raise TimeoutError(f'发送请求体超时（{timeout}s）')
            self._window_event.wait(timeout=min(5.0, max(0.1, deadline - time.time())))

    def request(
        self,
        url_host: str,
        path: str,
        method: str,
        headers: dict[str, str] | None,
        body: bytes | None,
        timeout: float,
        stream: bool = False,
    ) -> UpstreamResponse:
        '''在这条连接上发一个请求，并等它完成。

        两个阶段：
          阶段一（持锁）：分配 stream 号、登记、把请求帧放进发送队列
          阶段二（不持锁）：等自己的 Event 被读线程唤醒

        ★ 阶段二故意不在锁内等。因为等响应可能要几百毫秒，
          持锁等会把其它想发请求的线程全部堵死（多路复用就白做了）。
        '''
        all_headers = _build_h2_headers(self.ctx, url_host, path, method, headers, body)
        t_send = time.time()
        pending = _Pending(stream=stream)

        # ── 阶段一：下发请求 ────────────────────────────────────
        with self._state_lock:
            if self._closed:
                raise ConnectionError('连接已关闭')

            # 向 h2 库要一个还没用过的 stream 号（单数递增：1,3,5...）
            sid = self.conn.get_next_available_stream_id()
            self._pending[sid] = pending

            # 发请求头。没有 body 时直接把流标记为结束（end_stream=True）
            try:
                self.conn.send_headers(sid, all_headers, end_stream=not body)
            except BaseException:
                self._pending.pop(sid, None)
                raise

            # 把这一轮累积的帧一次性拿出来（在锁内取，保证顺序）
            out = self.conn.data_to_send()

        # 在锁外真正写 socket（写操作有自己的 _send_lock）
        self._send(out)

        if body:
            # ★ 请求体受 h2 发送窗口约束，交给 _send_body 按窗口切帧；
            #   失败时撤掉登记并重置这条流，否则它会以「半个请求」的状态
            #   挂在连接上（服务端一直等剩下的 body，直到超时）。
            try:
                self._send_body(sid, body, timeout)
            except BaseException:
                with self._state_lock:
                    self._pending.pop(sid, None)
                    try:
                        self.conn.reset_stream(sid)
                    except (h2.exceptions.H2Error, KeyError):
                        pass
                raise

        # ── 阶段二：等读线程把结果送回来 ────────────────────────
        if stream:
            # ★ 流式只等「响应头」，不等整个 body。
            #   如果这里仍等 done（流结束），stream 就退化成非流式了
            #   —— 实测会白等到整个 500KB 下载完才返回。
            if not pending.headers_ready.wait(timeout):
                with self._state_lock:
                    self._pending.pop(sid, None)
                    try:
                        self.conn.reset_stream(sid)
                    except (h2.exceptions.H2Error, KeyError):
                        pass
                raise TimeoutError(f'上游响应超时（{timeout}s）')
            if pending.error is not None:
                raise pending.error
            if not pending.status:
                raise ConnectionError('HTTP/2 未收到响应')
            # ★ 压缩字节直接流式透传：浏览器自己解压。
            #   gzip 是流式友好的，代理不解压反而更快、更省 CPU；
            #   proxy._forward 会把 content-encoding 原样转给浏览器。
            self.last_used = time.time()
            t_now = time.time()
            log.debug(
                '[perf] h2 %s %s ttfb=%.0fms stream=1',
                url_host,
                path,
                ((pending.headers_at or t_now) - t_send) * 1000,
            )
            return UpstreamResponse(
                status=pending.status,
                reason=http.client.responses.get(pending.status, ''),
                headers=pending.headers,
                body_iter=self._iter_body(pending, sid, timeout),
            )

        # wait() 返回 False 表示超时
        if not pending.done.wait(timeout):
            # 超时后要把登记撤掉，否则读线程以后收到这条流的数据会找不到主
            with self._state_lock:
                self._pending.pop(sid, None)
            raise TimeoutError(f'上游响应超时（{timeout}s）')

        # 连接中途断了，读线程会给每个等待者设置 error
        if pending.error is not None:
            raise pending.error

        self.last_used = time.time()

        # 流结束了但没收到状态码（说明对端异常关闭）
        if not pending.status:
            raise ConnectionError('HTTP/2 未收到响应')

        # 把分片拼起来，再按需解压。
        # ★ 防御：流式请求的数据在 queue 里而不是 body_parts。当前流式分支
        #   总是直接返回迭代器，不会走到这里；保留这个收集逻辑是为了将来
        #   新增的回退路径不会拿到空 body（解压失败 → 502 或白屏）。
        if pending.stream:
            parts: list[bytes] = []
            while True:
                item = pending.queue.get()
                if item is None:
                    break
                if isinstance(item, Exception):
                    raise item
                parts.append(item)
            resp_body = b''.join(parts)
        else:
            resp_body = b''.join(pending.body_parts)
        resp_headers = pending.headers
        # [perf] TTFB 看「等上游开始回」的时间，total 看整条响应的下载时间。
        # 两者差距大说明瓶颈在传输量，差距小说明在 RTT。
        t_end = time.time()
        log.debug(
            '[perf] h2 %s %s ttfb=%.0fms total=%.0fms bytes=%d',
            url_host,
            path,
            ((pending.headers_at or t_end) - t_send) * 1000,
            (t_end - t_send) * 1000,
            len(resp_body),
        )
        decoded = _decode_body(resp_body, _header_val(resp_headers, 'content-encoding'))
        if decoded is None:
            raise RuntimeError(
                '响应体解压失败（Content-Encoding=%s）'
                % _header_val(resp_headers, 'content-encoding')
            )

        # 只有真的解压过（返回的不是同一个对象），才把 content-encoding 头去掉。
        # 否则浏览器会拿未压缩的内容去解压，直接白屏。
        if decoded is not resp_body:
            resp_headers = [(k, v) for k, v in resp_headers if k.lower() != 'content-encoding']

        return UpstreamResponse(
            status=pending.status,
            reason=http.client.responses.get(pending.status, ''),
            headers=resp_headers,
            body=decoded,
        )

    def _iter_body(
        self, pending: _Pending, sid: int, idle_timeout: float
    ) -> Iterator[bytes]:
        '''流式读取响应体：读线程每收到一块就放进 queue，这里逐块 yield。

        idle_timeout 是「两块数据之间最多等多久」的兵底。上游有时既不
        发数据也不关连接（半死状态），没有这个上限时消费方会永久阻塞在
        queue.get() 上——worker 就漏掉了（实测漏过一个 52 分钟的任务，
        期间同域名的其它请求一直在排队）。

        ★ 流式请求的成败只能在这里判定：建会话时只等到「响应头」，
          正文还没开始传。所以「HEAD 通但 GET 挂」的坏 IP 只有走到
          这个生成器才会暴露——成功/失败的学习反馈都放在这里。
        '''
        ok = False
        sent = 0
        t0 = time.time()
        try:
            while True:
                try:
                    item = pending.queue.get(timeout=idle_timeout)
                except queue.Empty:
                    # 空闲超时可能是长轮询（Discourse 故意挂着），所以只记日志
                    # 不判 IP 故障。这条日志对排查「页面卡住」很关键。
                    log.debug(
                        '[stream] %s 正文空闲超时 %.1fs（已收 %d 字节，可能是长轮询）',
                        self.host, idle_timeout, sent,
                    )
                    raise TimeoutError(
                        f'{self.host} 响应体空闲超时（{idle_timeout:g}s 无数据）'
                    ) from None
                if item is None:
                    ok = True
                    break
                if isinstance(item, Exception):
                    log.debug(
                        '[stream] %s 正文传输中断（已收 %d 字节）: %s: %s',
                        self.host, sent, type(item).__name__, item,
                    )
                    raise item
                sent += len(item)
                yield item
                # ★ 背压释放端：这块数据已经被消费方拿走，把窗口还给上游。
                #   放在 yield 之后，保证「尚未被取走的数据」不会提前换回窗口。
                #   消费方 break / 提前退出时这里不执行，随后由 finally 重置流。
                self._ack_data(pending, sid, len(item))
        except Exception as e:  # noqa: BLE001
            # 正文传输报错：只要不是「空闲超时」，就是真故障，反馈到学习层。
            # ★ 为什么排除 TimeoutError：那是本函数自己抛的空闲超时，
            #   Discourse 的长轮询（/message-bus/poll）就是故意挂着不返回。
            #   把它当成 IP 故障的话，linux.do 每开一个页面就会累计两次
            #   「失败」，反过来把一个好好的 IP 剔掉。
            if not isinstance(e, TimeoutError):
                _note_biz_fail(self.host, self.ip)
            raise
        finally:
            # 正文完整传完：清零失败计数。
            # ★ 提前退出（GeneratorExit / 消费方 break）时 ok=False，
            #   既不记成功也不记失败，保持中性。
            if ok:
                log.debug(
                    '[stream] %s 正文传完 %d 字节 耗时%.0fms ip=%s',
                    self.host, sent, (time.time() - t0) * 1000, self.ip,
                )
                _note_biz_ok(self.host)
            if not pending.ended:
                # 消费者提前退出（浏览器关页/断开）或空闲超时：
                # ① 必须从 _pending 里摘掉：否则 inflight 永远 >0，
                #    这条会话既不会因空闲被回收，也会白占流额度；
                # ② 重置上游流，否则服务端会继续把整个响应推过来。
                with self._state_lock:
                    self._pending.pop(sid, None)
                    try:
                        self.conn.reset_stream(sid)
                    except (h2.exceptions.H2Error, KeyError):
                        pass


# 「探测请求没有正文」时假定吞吐的下限（KB/s）。
# 见 _pick_fastest.measure 里为什么需要它。
_ASSUMED_MIN_KBPS = 50.0

# 估算「一次访问要多久」时用的参考传输量（KB）。
# ★ 数据来源：从真实运行日志统计各 host 的线上传输字节（gzip 后）：
#     github.com        p50 49KB  p90 50KB  max 140KB
#     linux.do          p50  6KB  p90 80KB  max  85KB
#     idcflare.com      p50 57KB  p90 58KB
#     githubassets.com  p50  9KB  p90 54KB  max 2MB
#   页面型几乎都在 60KB 以内。原来写死 300KB，等于把吞吐的权重放大约 5 倍，
#   会让「RTT 差但带宽好」的 IP 压过「RTT 好、带宽也够用」的 IP——
#   而首屏体验恰恰是 RTT 主导的。
# ★ 文件型（raw / objects / codeload 等）单个文件常是几百 KB 到几 MB，
#   吞吐才是主导，所以给一个大得多的参考值。
_PAGE_REF_KB = 60.0
_FILE_REF_KB = 500.0

# 以「下载单个文件」为主的域名：选 IP 时吞吐权重要高。
_FILE_LIKE_HOSTS = frozenset({
    'raw.githubusercontent.com',
    'objects.githubusercontent.com',
    'media.githubusercontent.com',
    'codeload.github.com',
    'gist.githubusercontent.com',
    'github-registry-files.githubusercontent.com',
    'pkg-containers.githubusercontent.com',
})


def _pick_params(host: str) -> tuple[float, float]:
    '''返回 (参考传输量 KB, early_stop 毫秒)。

    early_stop 必须跟着 ref_kb 一起调：估算是「TTFB + ref_kb/吞吐」，
    参考量降到 60KB 后典型分数会从 ~800ms 掉到 ~300ms，若继续用 900ms
    作阈值，几乎所有候选都会被判「已经够快」，等于取消并发择优。
    '''
    if host.lower() in _FILE_LIKE_HOSTS:
        return _FILE_REF_KB, 1000.0
    return _PAGE_REF_KB, 300.0


def _all_connect_failed(fails: dict[str, int]) -> bool:
    '''候选是否基本都卡在「连不上」这一层（TCP / TLS）。

    用来判断 HEAD 兜底还有没有意义：兜底同样要建连，连不上就是连不上，
    再跑一轮只会白等一个 hard_cap（实测 4s）。

    ★ 判据是「≥ 90% 失败在 connect 层」，而不是「100%」：
      实测全断场景下常是 25 个 connect 失败 + 1 个 probe 超时，
      那 1 个 probe 超时的最终也没建立起可用会话，为了它跑一轮
      HEAD 兜底要白等 3 秒（实测 2.97s）。
    '''
    if not fails:
        return False
    total = sum(fails.values())
    connect_fail = sum(v for k, v in fails.items() if k.startswith('connect:'))
    return connect_fail >= total * 0.9


class _H2Pool:
    '''按域名维护若干条 h2 连接，尽量让请求复用已有连接。

    【为什么需要「池」而不是一条连接】
    一条连接最多并行 64 条流（MAX_STREAMS）。通常够用，
    但如果遇到 64 个并发请求同时进来，第 65 个就需要另一条连接。
    所以每个域名允许最多 4 条连接，用完再新建。

    【单飞（single-flight）是什么意思】
    预热线程和用户的第一个请求可能同时到达，此时都没连接。
    如果不加锁，两个线程会各自握手建一条 —— 白做一次 400ms 的握手，
    其中一条还被丢掉。所以新建连接时用 per-host 锁保证“只建一条，其余等待”。
    '''

    MAX_SESSIONS_PER_HOST = 4

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        # {域名: [会话, 会话, ...]}
        self._sessions: dict[str, list[_H2Session]] = {}
        self._lock = threading.Lock()
        # 每个域名一把“新建连接”的锁，用于单飞
        self._new_locks: dict[str, threading.Lock] = {}
        # 后台择优：记录正在跑的 host，避免同一域名重复起线程
        self._bg_lock = threading.Lock()
        self._bg_hosts: set[str] = set()

    def _new_lock(self, host: str) -> threading.Lock:
        '''取某域名的建连锁（没有则创建一个）。'''
        with self._lock:
            return self._new_locks.setdefault(host, threading.Lock())

    def _pick_locked(self, host: str) -> _H2Session | None:
        '''选一条能用的会话（调用时须持 self._lock），顺手回收空闲的。

        返回 None 表示当前没有可复用会话，调用方应该去新建。
        选择策略：在可用会话里挑 inflight 最小的，把负载摊平。
        '''
        lst = self._sessions.get(host) or []
        kept: list[_H2Session] = []
        expired: list[_H2Session] = []
        now = time.time()
        for s in lst:
            if s.closed:
                continue
            # 读线程不再因空闲关闭连接，所以这里要主动回收：
            # 空闲超过阈値且没有在跑的请求，就不要白占 socket 了
            if s.inflight == 0 and (now - s.last_used) >= s.IDLE_TIMEOUT:
                expired.append(s)
                continue
            kept.append(s)
        if expired:
            self._sessions[host] = kept
            for s in expired:
                s.close()
        cands = [s for s in kept if s.usable]
        if not cands:
            return None
        # 选流数最少的，把负载平摊到已有连接上
        return min(cands, key=lambda s: s.inflight)

    @staticmethod
    def _forget_learned(host: str) -> None:
        '''丢掉「学到的 IP」与失败计数，但**保留候选缓存**。

        ★ 2026-12-09：不再清 `_ip_cache`。实测 idcflare.com 出现
          「已学 IP 单次握手超时 + DoH 端点同时 RemoteDisconnected」，
          旧实现把 3 个候选一起清掉 → 两轮解析都空 → 直接 10s 冷却，
          一次丢了 69 个 CSS/JS 请求。保留候选后，第 1 轮还能用另两个 IP 重试。
        ★ 真正的「这个 IP 坏了」由 `_note_biz_fail`（连续 2 次真实请求失败）
          负责，那里会连候选一起清。
        '''
        _good_ip.pop(host, None)
        _biz_fail.pop(host, None)

    def _probe_head(self, host: str, sess: _H2Session) -> None:
        '''轻量存活检查（HEAD），只在吞吐测速全失败时兜底用。

        ★ 为什么需要它：吞吐预检要发 GET 并读 64KB，网络拥塞时 10 个候选
          可能全部超时。没有兜底的话就会出现「20 个候选均未建立会话」的 502——
          但那些 IP 其实能连、只是慢。退一步用最便宜的 HEAD 确认
          「这个 IP 在服务这个域名」，先把页面打开，不因测不出速度而完全不服务。
        '''
        resp = sess.request(
            host, '/', 'HEAD', None, None, timeout=self.cfg.probe_timeout
        )
        status = resp.status
        if status == 400 or status >= 500:
            raise RuntimeError(f'上游返回 {status}（这个 IP 不服务 {host}）')

    def _race_candidates(
        self,
        host: str,
        cands: list[str],
        ech_bytes: bytes | None,
        measure,
        *,
        tag: str,
        first_wins: bool,
        grace: float = 0.0,
        early_stop: float | None = None,
        usable=None,
        first_usable: bool = False,
        probe_timeout: float | None = None,
    ) -> tuple[list[tuple[float, str, _H2Session]], dict[str, int]]:
        '''并发探测一组候选，返回 ((score, ip, 会话) 列表, 失败原因统计)。

        score 越小越好。失败统计的 key 带阶段前缀（connect: / probe:），
        供调用方判断「是连不上还是服务不健康」。

        ★ 这是 _pick_fastest / _fallback_pick 的**共同骨架**：两者只差
          「探测什么」和「何时停」，线程池 / 锁 / 快照 / 清理完全一样。
          之前各写一份，改一处就得同步改两处，容易漏（实际已经漏过一次：
          快照加锁只修了一边）。

        参数：
          measure      探测函数 (host, sess) -> score；抛异常视为不可用
          tag          日志前缀，如 'pick' / 'fallback'
          first_wins   第一个成功就停（兜底场景：能打开比最优重要）
          grace        拿到第一个「可接受」结果后再多等这么久，看有无更好的
          early_stop   score 达到该值就停（已经够快，不必等剩下的）
          usable       (score, ip) -> bool，判断结果是否「可接受」。传入时
                       grace 只在出现可接受结果后才开始计时：
                       ★ 301 + 空 body 的 IP 完成得极快（不传数据），若按
                         「任意结果」计时，grace 窗口会被它占掉，真正能传
                         数据的候选还没测完就被切断——实测就是因此把
                         518KB/s 的 IP 输给了 146ms 的 301。
        '''
        results: list[tuple[float, str, _H2Session]] = []
        guard = threading.Lock()
        done = threading.Event()
        # 失败原因统计：区分「连不上」与「能连但测不出」，排查时一眼看出。
        fails: dict[str, int] = {}
        t_all = time.time()
        log.debug(
            '[%s] %s 开始并发探测 %d 个候选（并发上限 %d）%s',
            tag, host, len(cands), min(len(cands), 32), cands,
        )

        def work(ip: str) -> None:
            sess: _H2Session | None = None
            t0 = time.time()
            # 记录失败发生在哪一层：connect（TCP/TLS 连不上）还是 probe
            # （能连上，但这个 IP 不服务该 host / 预检超时）。
            # 两者必须区分：全是 connect 失败时，HEAD 兜底也必然连不上。
            stage = 'connect'
            try:
                tls, rip, ctx = open_tls(host, self.cfg, ech_bytes, only_ip=ip)
                stage = 'probe'
                ech_ok = ech_effective(tls, host) if ech_bytes else False
                sess = _H2Session(host, tls, rip, ctx, ech_ok)
                score = measure(host, sess)
                with guard:
                    if done.is_set():
                        # 已经选完/到时，别把会话留下（否则泄漏）
                        sess.close()
                        sess = None
                        return
                    results.append((score, ip, sess))
                    sess = None  # 所有权交给 results
                    ok_usable = usable is None or usable(score, ip)
                    if (
                        first_wins
                        or (first_usable and ok_usable)
                        or (early_stop is not None and score <= early_stop)
                    ):
                        if first_usable and ok_usable and not first_wins:
                            log.debug(
                                '[%s] %s %s 首个可用结果（%.0fms 分数=%.0f），'
                                '立即收工不等比较',
                                tag, host, ip, (time.time() - t0) * 1000, score,
                            )
                        done.set()
                log.debug(
                    '[%s] %s %s 通过（%.0fms，分数=%.0f）',
                    tag, host, ip, (time.time() - t0) * 1000, score,
                )
            except Exception as e:  # noqa: BLE001
                name = type(e).__name__
                key = f'{stage}:{name}'
                with guard:
                    fails[key] = fails.get(key, 0) + 1
                log.debug(
                    '[%s] %s %s 失败（%.0fms，%s 阶段）: %s: %s',
                    tag, host, ip, (time.time() - t0) * 1000, stage, name, e,
                )
            finally:
                if sess is not None:
                    sess.close()

        # ★ 32 而不是 12：候选数经 max_candidates=32 封顶，一批就能全发出去。
        #   以前 12 并发遇 26 个候选要分 2 批，每批吃满 hard_cap（4s）——
        #   全失败场景下光探测就 8s。实测改 32 后一批就能拿到结果。
        #   每个 worker 只做一次 connect+握手，开销可忽。
        pool = ThreadPoolExecutor(max_workers=min(len(cands), 32))
        futs = [pool.submit(work, ip) for ip in cands]
        # 硬上限：建连(tcp_connect_timeout)+预检(probe_timeout) 的最坏叠加再加余量
        hard_cap = (
            self.cfg.probe_timeout if probe_timeout is None else probe_timeout
        ) + 2.0
        first_at: float | None = None
        try:
            while True:
                now = time.time()
                if results and first_at is None:
                    # ★ 传了 usable 时，只有出现「可接受」结果才开始 grace 计时。
                    #   否则快而无用的结果（301 空 body）会把 grace 窗口耗掉。
                    ready = usable is None or any(
                        usable(sc, ip) for sc, ip, _ in results
                    )
                    if ready:
                        first_at = now
                        if grace > 0:
                            log.debug(
                                '[%s] %s 首个可用结果 %.0fms，再等 %.1fs 看有无更快的',
                                tag, host, (now - t_all) * 1000, grace,
                            )
                if done.is_set():
                    break
                if first_at is not None and now - first_at >= grace:
                    break
                if now - t_all >= hard_cap:
                    log.debug('[%s] %s 达硬上限 %.1fs，停止等待剩余候选',
                              tag, host, hard_cap)
                    break
                if not any(not f.done() for f in futs):
                    break
                wait(futs, timeout=0.1, return_when=FIRST_COMPLETED)
        finally:
            done.set()
            for f in futs:
                f.cancel()
            # wait=False：留弃的线程跑完后自己关会话，不阻塞主流程
            pool.shutdown(wait=False)
        # ★ 必须在 guard 内取快照：worker 只在「持 guard 且 done 未置位」时
        #   才 append 并把 sess 置 None（认为所有权已交出）。若这里不加锁，
        #   晚到的 worker 可能在主线程读完 results 后才 append，
        #   那条会话就永远没人关 -> 泄漏。
        with guard:
            snapshot = list(results)
            fails_snapshot = dict(fails)
        log.debug(
            '[%s] %s 并发探测结束：成功 %d/%d，失败原因 %s，总耗时 %.0fms',
            tag, host, len(snapshot), len(cands),
            fails_snapshot or '无', (time.time() - t_all) * 1000,
        )
        return snapshot, fails_snapshot

    def _pick_fastest(
        self, host: str, ips: list[str], ech_bytes: bytes | None,
        limit: int | None = None, first_usable: bool = False,
        probe_timeout: float | None = None,
    ) -> tuple[tuple[float, str, _H2Session] | None, dict[str, int]]:
        '''从候选里挑真实速度最快的一个。

        返回 ((kbps, ip, 会话) | None, 失败统计)。失败统计带阶段前缀
        （connect: / probe:），供 _new 判断要不要再跑 HEAD 兜底。

        limit：本次参与探测的候选数（默认 probe_top_n）。
        第 2 轮兜底时传 len(ips)，把第 1 轮没试过的候选全部覆盖。

        first_usable：拿到第一个「能传数据」的候选就立即返回，不等 grace。
        首屏优先；更好的留给后台 _spawn_bg_rank 事后补上。
        '''
        cands = ips[: (len(ips) if limit is None else max(1, limit))]
        if not cands:
            return None, {}
        # ★ Fastly-only 域名走轻量路径：候选少且固定，吞吐探测不划算。
        if _is_fastly_only(host):
            return self._pick_fastly_only(host, cands, ech_bytes)
        # 排序依据：预估传完 ref_kb 的总耗时 = TTFB + ref_kb/吞吐。
        # 用户感知的是「要多久才能看到内容」，只看吞吐会忽略首字节延迟。
        # ref_kb 按域名类型分档，见 _pick_params 的说明。
        ref_kb, early_stop_ms = _pick_params(host)
        # ★ 把「按什么标准排的」写清楚：排查「为什么选了一个慢 IP」时，
        #   先看这一行就能知道当前用的是哪套权重，而不是去猜。
        log.debug(
            '[pick] %s 分档=%s ref_kb=%.0fKB early_stop=%.0fms 探测 %d/%d 个候选%s',
            host,
            '文件型' if ref_kb == _FILE_REF_KB else '页面型',
            ref_kb, early_stop_ms, len(cands), len(ips),
            '（首命中即用，不等比较）' if first_usable else '',
        )
        kbps_of: dict[str, float] = {}

        def measure(h: str, sess: _H2Session) -> float:
            ttfb_ms, kbps = self._probe(h, sess, probe_timeout)
            kbps_of[sess.ip] = kbps
            # ★ kbps == 0 表示探测请求没有正文（301 / 204 等），量不出吞吐。
            #   绝不能按「0 成本」算：不服务该 host 的 IP 会回 301 + 空 body，
            #   TTFB 天然最低，按 0 成本算会让它拿下全场最小分，还会被
            #   early_stop 立即锁定，把真正能传的候选（206 + 518KB/s）挤掉。
            #   按保守低吞吐折算，让它排在真能传输的候选之后；
            #   若全部候选都无正文（raw 根路径本来就 301），相对顺序仍按 TTFB 排。
            eff_kbps = kbps if kbps > 0 else _ASSUMED_MIN_KBPS
            est = ttfb_ms + (ref_kb / eff_kbps) * 1000.0
            log.debug(
                '[pick] %s %s TTFB=%.0fms 吞吐=%.0fKB/s%s 预估%.0fKB耗时=%.0fms',
                h, sess.ip, ttfb_ms, kbps,
                '' if kbps > 0 else '（无正文，按%.0fKB/s折算）' % _ASSUMED_MIN_KBPS,
                ref_kb, est,
            )
            return est

        found, fails = self._race_candidates(
            host, cands, ech_bytes, measure,
            tag='pick', first_wins=False,
            # first_usable：拿到第一个「能传数据」的就立即收工，不等比较；
            # 更优的交给后台 _spawn_bg_rank 事后补上（首屏优先）。
            grace=0.0 if first_usable else 0.4,
            early_stop=early_stop_ms,
            # ★ 只有「量出吞吐」的结果才算可接受，grace 才从那时开始计时。
            #   raw 例外：它的所有候选根路径都是 301（无正文），若也要求
            #   「量出吞吐」就永远等不到，白等到 hard_cap。对已知无正文的
            #   域名保持原行为（任意结果即计时），相对顺序仍按 TTFB 排。
            usable=(
                None if _is_fastly_only(host)
                else (lambda sc, ip: kbps_of.get(ip, 0.0) > 0)
            ),
            first_usable=first_usable,
            probe_timeout=probe_timeout,
        )
        if not found:
            log.debug('[pick] %s 无任何候选通过吞吐预检', host)
            return None, fails
        found.sort(key=lambda x: x[0])
        if log.isEnabledFor(logging.DEBUG):
            # ★ 「量不出吞吐」不等于「没有 IP 服务这个 host」：
            #   很多域名的根路径本来就返回 301/302（例如 avatars 返回
            #   302 + 41 字节，但真实头像路径照样是 200），样本过小时
            #   也归到这一类。两者后果一样——只能退回按 TTFB 排序，
            #   所以这里只陈述事实，不下「不服务」的结论。
            no_body = [ip for _sc, ip, _s in found if kbps_of.get(ip, 0.0) <= 0]
            if len(no_body) == len(found):
                log.debug(
                    '[pick] %s %d 个候选的探测请求都量不出吞吐'
                    '（根路径 3xx/空响应或样本过小），只能按 TTFB 排序',
                    host, len(found),
                )
            elif no_body:
                log.debug(
                    '[pick] %s %d/%d 个候选量不出吞吐（按 %.0fKB/s 折算）：%s',
                    host, len(no_body), len(found), _ASSUMED_MIN_KBPS,
                    ', '.join(no_body),
                )
            log.debug(
                '[pick] %s 排名（ref_kb=%.0fKB）: %s',
                host, ref_kb,
                ', '.join('%.0fms(%s)' % (sc, ip) for sc, ip, _ in found),
            )
        best = found[0]
        for _, _, s in found[1:]:
            s.close()
        # ★ 带上「与次优的差距」：差距很小时这个选择不稳定，
        #   下次网络抖动就可能换 IP。排查「IP 老是变」时看这个。
        best_kbps = kbps_of.get(best[1], 0.0)
        if len(found) > 1:
            gap = '，比次优 %s 快 %.0fms' % (found[1][1], found[1][0] - best[0])
        else:
            gap = '（唯一通过的候选）'
        log.debug(
            '[pick] %s 选定 %s（est=%.0fms 吞吐=%.0fKB/s%s）%s，已关掉其余 %d 条候选会话',
            host, best[1], best[0], best_kbps,
            '' if best_kbps > 0 else ' 无正文',
            gap, len(found) - 1,
        )
        return (kbps_of.get(best[1], 0.0), best[1], best[2]), fails

    def _pick_fastly_only(
        self, host: str, cands: list[str], ech_bytes: bytes | None
    ) -> tuple[tuple[float, str, _H2Session] | None, dict[str, int]]:
        '''Fastly-only 域名的轻量选 IP：按 TCP 延迟序逐个试，只做 HEAD。

        ★ 为什么可以跳过吞吐探测：这类域名的候选只有 4 个 Fastly 边缘
          （实测固定是 185.199.108-111.133），而跑一轮「5 个候选并发
          TLS + 64KB 下载」要 2s 以上（日志实测「选 IP」p50 2198ms）。
          它们之间的吞吐差异远小于这个探测成本。
        ★ 仍然做 HEAD：open_tls 只验到 TLS 层，存在「握手成功但 HTTP
          不响应」的半死 IP。HEAD 只要一次往返，比 64KB 便宜得多。
        ★ 返回 kbps=0：与「兜底路径未测吞吐」的语义一致，_new 会走
          「仅存活检查」的日志分支。
        '''
        fails: dict[str, int] = {}
        for ip in cands:
            try:
                tls, rip, ctx = open_tls(host, self.cfg, ech_bytes, only_ip=ip)
            except Exception as e:  # noqa: BLE001
                key = f'connect:{type(e).__name__}'
                fails[key] = fails.get(key, 0) + 1
                log.debug(
                    '[pick] %s %s 握手失败（%s），试下一个', host, ip, type(e).__name__
                )
                continue
            sess = _H2Session(host, tls, rip, ctx, False)
            try:
                self._probe_head(host, sess)
            except Exception as e:  # noqa: BLE001
                key = f'probe:{type(e).__name__}'
                fails[key] = fails.get(key, 0) + 1
                log.debug(
                    '[pick] %s %s HEAD 检查失败（%s），试下一个',
                    host, ip, type(e).__name__,
                )
                sess.close()
                continue
            log.debug(
                '[pick] %s 选定 %s（Fastly-only 轻量路径：'
                '跳过吞吐探测，仅 HEAD 存活检查）',
                host, ip,
            )
            return (0.0, ip, sess), fails
        return None, fails

    def _fallback_pick(
        self, host: str, ips: list[str], ech_bytes: bytes | None,
        limit: int | None = None,
    ) -> tuple[float, str, _H2Session] | None:
        '''吞吐测速全失败时的兜底：并发做 HEAD 存活检查，先成功的先用。

        ★ 为什么必须并发：串行试 10 个候选，每个失败都要等满建连超时
          （tcp 1.5s），实测一次兜底就要 16 秒，两轮下来建会话 40 秒，
          用户看到的就是「页面卡死」。并发后只需等最快那个（~1.5s）。
        ★ 为什么第一个成功就用：兜底场景下「能打开」比「最优」重要。
        '''
        cands = ips[: (len(ips) if limit is None else max(1, limit))]
        if not cands:
            return None
        log.debug(
            '[fallback] %s HEAD 兜底检查 %d/%d 个候选', host, len(cands), len(ips)
        )

        def measure(h: str, sess: _H2Session) -> float:
            self._probe_head(h, sess)
            return 0.0

        found, _fails = self._race_candidates(
            host, cands, ech_bytes, measure, tag='fallback', first_wins=True,
        )
        if not found:
            return None
        best = found[0]
        for _, _, s in found[1:]:
            s.close()
        return best

    def _spawn_bg_rank(
        self, host: str, ips: list[str], ech_bytes: bytes | None,
        current_ip: str, current_kbps: float,
    ) -> None:
        '''后台把剩余候选的吞吐也测一遍，找到更好的就更新「学到的 IP」。

        ★ 为什么需要它：首次建会话用 first_usable 快速启动（第一个能传的
          候选就用），它未必是最快的。这个后台任务在用户已经拿到内容
          之后继续测，找到显著更快的就写进 _good_ip —— 等当前会话空闲
          回收（IDLE_TIMEOUT）后，下次新建会话自然就用上更快的那个。
        ★ 为什么不在当前会话上直接切：h2 连接一旦建立，迁移成本极高
          （重新握手 + 预检），而且会打断正在传输的流。这里只改
          「下次用哪条」，不动正在服务的那条。
        ★ 同一域名只跑一个后台任务（_bg_hosts 去重）：首屏并发建会话时
          会有很多线程同时走到这里，不去重会起几十个后台线程。
        '''
        if not ips:
            return
        with self._bg_lock:
            if host in self._bg_hosts:
                return
            self._bg_hosts.add(host)
        log.debug(
            '[bg-rank] %s 后台启动：再测 %d 个候选的吞吐（当前用 %s %.0fKB/s）',
            host, len(ips), current_ip, current_kbps,
        )

        def work() -> None:
            try:
                ref_kb, _early = _pick_params(host)
                kbps_of: dict[str, float] = {}

                def measure(h: str, sess: _H2Session) -> float:
                    ttfb_ms, kbps = self._probe(h, sess)
                    kbps_of[sess.ip] = kbps
                    eff = kbps if kbps > 0 else _ASSUMED_MIN_KBPS
                    return ttfb_ms + (ref_kb / eff) * 1000.0

                found, _fails = self._race_candidates(
                    host, ips, ech_bytes, measure, tag='bg-rank',
                    first_wins=False, grace=2.0, early_stop=None,
                    usable=lambda sc, ip: kbps_of.get(ip, 0.0) > 0,
                )
                for _sc, _ip, s in found:
                    s.close()
                best_ip, best_kbps = '', 0.0
                for ip, kb in kbps_of.items():
                    if kb > best_kbps:
                        best_ip, best_kbps = ip, kb
                # 必须显著更快才换，否则会在噪声里来回跳
                if best_ip and best_ip != current_ip and best_kbps > current_kbps * 1.25:
                    _good_ip[host] = best_ip
                    log.debug(
                        '[bg-rank] %s 后台择优：%s(%.0fKB/s) 取代 %s(%.0fKB/s)，'
                        '当前会话空闲回收后生效',
                        host, best_ip, best_kbps, current_ip, current_kbps,
                    )
                else:
                    log.debug(
                        '[bg-rank] %s 后台测完无更优（当前 %s %.0fKB/s，'
                        '候选最好 %s %.0fKB/s）',
                        host, current_ip, current_kbps, best_ip or '-', best_kbps,
                    )
            except Exception as e:  # noqa: BLE001
                log.debug('[bg-rank] %s 后台测速异常: %s: %s', host, type(e).__name__, e)
            finally:
                with self._bg_lock:
                    self._bg_hosts.discard(host)

        threading.Thread(target=work, daemon=True, name=f'bg-rank-{host}').start()

    def _try_learned(
        self, host: str, learned: str, ech_bytes: bytes | None
    ) -> _H2Session | None:
        '''尝试复用「上次学到的 IP」，成功返回会话，失败返回 None 并清记录。

        ★ 这里用 **HEAD 存活检查**而不是吞吐预检：这个 IP 是当初挑中时
          已经量过吞吐的，现在只需要确认「它还活着」。若每次建连都重下
          64KB，一个页面开十几个域名就是白白多传几百 KB。
          真正变慢的情况由业务层 _biz_fail 负责纠正。
        ★ 连接层失败（TCP 超时 / TLS 报错 / 连接被重置）**不重试**：
          实测那类失败要等满超时，重试只是再白等一个超时。
          只有「能连上但预检不过」才重试一次（瞬时 5xx / 网络抖动）。
        '''
        try:
            tls, ip, ctx = open_tls(host, self.cfg, ech_bytes, only_ip=learned)
        except Exception as e:  # noqa: BLE001
            log.debug(
                '[learn] %s 已学 IP %s 连不上（%s），不重试，直接重学',
                host, learned, type(e).__name__,
            )
            self._forget_learned(host)
            return None

        ech_ok = ech_effective(tls, host) if ech_bytes else False
        sess = _H2Session(host, tls, ip, ctx, ech_ok)
        for attempt in range(2):
            try:
                self._probe_head(host, sess)
                # 复用成功：失败计数清零。
                _biz_fail.pop(host, None)
                log.debug('[learn] %s 复用已学 IP %s', host, ip)
                return sess
            except Exception as e:  # noqa: BLE001
                if attempt == 0:
                    log.debug(
                        '[learn] %s 已学 IP %s 预检首次失败（%s），再试一次',
                        host, learned, type(e).__name__,
                    )
                    continue
                log.debug(
                    '[learn] %s 已学 IP %s 预检连续两次失败（%s），丢弃重学',
                    host, learned, type(e).__name__,
                )
                sess.close()
                self._forget_learned(host)
                return None
        return None

    def _new(self, host: str, ech_bytes: bytes | None) -> _H2Session:
        '''新建一条 h2 会话，并对它做一次真实可用性预检。

        ★ 为什么必须预检：实测发现存在「半死」的 IP——TCP 和 TLS 都能
          握手成功（140.82.113.4: TLS 469ms），但 h2 请求发出去没有任何响应
          （4 秒超时）。open_tls 只验证到 TLS 层，挑不出这种连接，一旦选中
          就会卡到 read_timeout（60s），用户看到的是「页面一直转、加载不出来」。

          预检失败就把这个 IP 记入 skip，让 open_tls 换下一个候选。
        '''
        # ★ 需要 ECH 的域名拿不到 ECH 时直接失败（2026-12-06）：
        #   实测 linux.do / idcflare 的明文 SNI 在 30~300ms 内就被 RST，
        #   跑完两轮探测 + 10s 冷却只会让用户看到「转圈→打不开」。
        #   ★ 不进冷却：冷却会把「配置暂时缺失」错记成「网络不可用」，
        #   导致 DoH 恢复后还要多等 10s；下一次请求会重新取 ECH（否定缓存仅 60s）。
        if ech_bytes is None and needs_ech(host):
            raise RuntimeError(
                f'{host} 未取得 ECH 配置（DoH 暂不可用），已跳过明文重试'
            )
        # ★ 上次全失败且还在冷却期：直接把异常报回去，不再跑一遍 7~10 秒。
        #   实测全断场景下用户连续刷新，每次都白等两轮探测。
        _cd = _fail_until.get(host, 0.0)
        if _cd > time.time():
            remain = _cd - time.time()
            log.debug(
                '[new] %s 上次探测全部失败，冷却中（还剩 %.1fs），快速失败',
                host, remain,
            )
            raise RuntimeError(
                f'{host} 上次所有候选均失败，{remain:.0f}s 后重试'
            )
        # ① 先试「上次学到的 IP」：命中就能省掉解析 + 测速 + 多次预检。
        learned = _good_ip.get(host)
        # ★ 入口全景：排查「为什么这个域名又慢了」时，一行就能看出
        #   它是复用还是重学、上一个学习结果还在不在。只进文件不占控制台。
        log.debug(
            '[new] %s 开始建会话｜已学 IP=%s｜失败计数=%d',
            host, learned or '无', _biz_fail.get(host, 0),
        )
        if learned:
            sess = self._try_learned(host, learned, ech_bytes)
            if sess is not None:
                _fail_until.pop(host, None)
                return sess

        # ② 完整流程：最多两轮。第一轮用当前候选，全失败后清 IP 缓存
        #    重新解析（会重新测速排序），再试一轮。
        last: Exception | None = None
        round1_ips: list[str] = []
        for round_no in range(2):
            t_round = time.time()
            try:
                ips = resolve_ips(host, self.cfg)
            except Exception as e:  # noqa: BLE001
                last = e
                ips = []
            if round_no == 0 and ips:
                round1_ips = list(ips)
            elif round_no == 1 and round1_ips:
                # ★ 关键：第 1 轮全失败时会清 _ip_cache 重解析，而 DoH 是轮询的
                #   ——第 2 轮拿到的往往是一批**不同的** IP（日志实测：第 1 轮
                #   的 20.6.7.17 在第 2 轮就没出现）。
                #   只测新候选的话，第 1 轮那些「TLS 通但 HTTP 慢」的就被永远
                #   放弃了。这里把两轮合并去重，保证两轮的候选都能覆盖到。
                merged = list(dict.fromkeys(round1_ips + list(ips)))
                total_merged = len(merged)
                if total_merged > self.cfg.max_candidates:
                    # ★ 必须截断：_race_candidates 的 hard_cap（= probe_timeout + 2.0）
                    #   是**整轮共享**的，而并发上限只有 32。候选超过 32 就会分批，
                    #   第二批只能在剩余预算里跑——很可能还没开始探测就被硬上限
                    #   截断，提交了也白提交。
                    #   两轮各取一半，保证第 1 轮那批半活 IP 和新候选都有代表。
                    half = max(1, self.cfg.max_candidates // 2)
                    merged = list(dict.fromkeys(round1_ips[:half] + list(ips)[:half]))
                    log.debug(
                        '[pick] %s 第2轮：合并 %d 个超过上限，两轮各取前 %d 个 -> %d 个',
                        host, total_merged, half, len(merged),
                    )
                elif total_merged > len(ips):
                    log.debug(
                        '[pick] %s 第2轮：合并两轮候选 %d + %d -> %d 个（去重）',
                        host, len(round1_ips), len(ips), total_merged,
                    )
                ips = merged
            # ★ 第 2 轮：**全部候选重测**（含第 1 轮已经试过的），而不再是「只测剩余」。
            #   为什么改：第 1 轮里有一批 IP 属于「TLS 握手能过、HTTP 响应慢」
            #   （日志里的 probe:TimeoutError）——它们被 2.0s 判失败，
            #   但用 4.0s 往往就能成功（实测 140.82.112.3 要 1.96~2.27s）。
            #   以前第 2 轮只测剩余候选，结果这批「半活」的 IP 被永久放弃，
            #   而剩下那批又常常全是 connect 失败（TCP 层就不通）。
            #   实测日志：第1轮 6 个 probe 超时，第2轮 16 个全 connect 失败
            #   → 两轮都白跑，用户看到 github.com 打不开。
            #   代价：第 2 轮候选从「最多 15 个」变成「两轮合并后的」。
            #   但为了防 hard_cap（整轮共享）把后面的候选截死，合并后若
            #   超过 max_candidates（32）就两轮各取一半截断到上限以内，
            #   保证一批发完、每个候选都能真正跑到。
            #   只在第 1 轮全失败时才会走到，而且第 1 轮的候选排在前面
            #   （合并顺序），优先重试那批半活的。
            probe_limit = self.cfg.probe_top_n
            if round_no == 1 and ips:
                log.debug(
                    '[pick] %s 第2轮：全部 %d 个重测（4.0s 超时，'
                    '捞回第1轮「TLS 通但 HTTP 慢」的）',
                    host, len(ips),
                )
                probe_limit = len(ips)
            if not ips:
                last = last or RuntimeError(f'{host} 无法解析出任何候选 IP')
                log.debug('[pick] %s 第%d轮：候选为空', host, round_no + 1)
            else:
                log.debug(
                    '[pick] %s 第%d轮：候选 %d 个（TCP 延迟序前 %d 个参与吞吐测速）',
                    host, round_no + 1, len(ips), min(len(ips), probe_limit),
                )
                t_pick = time.time()
                picked, pick_fails = self._pick_fastest(
                    host, ips, ech_bytes, limit=probe_limit, first_usable=True,
                    # ★ 第 2 轮是兜底：第 1 轮已用 2s 快速筛过一遍，
                    #   剩下这些如果也是慢响应，值得多等一会儿。
                    #   实测 140.82.112.3 的成功耗时 1.96~2.27s，
                    #   2.0s 只够盖住其中一半，4.0s 能盖全。
                    probe_timeout=4.0 if round_no == 1 else None,
                )
                if picked is None:
                    # ★ 第 1 轮失败但还有没试过的候选：直接进第 2 轮。
                    #   第 2 轮会重新解析（候选更多），这次 fallback 几乎必然
                    #   白做——实测全断场景下它白等 1.6s。
                    if round_no == 0 and len(ips) > self.cfg.probe_top_n:
                        log.debug(
                            '[pick] %s 第1轮失败，还有 %d 个候选没试，'
                            '跳过 HEAD 兜底直接进第2轮',
                            host, len(ips) - self.cfg.probe_top_n,
                        )
                        # ★ 这里刻意**不写 last**：第 1 轮只是「跳过兜底」，
                        #   不是最终失败原因。写进去会被后面所有
                        #   `last = last or ...` 挡住，导致第 2 轮真实跑了
                        #   却仍报「第1轮 N 个候选均失败」（已实际踩到）。
                    elif _all_connect_failed(pick_fails):
                        # ★ 所有候选都卡在 TCP/TLS 层：HEAD 兜底同样要建连，
                        #   必然也超时，白等一个 hard_cap（实测 4s）。
                        #   网络故障时这一点尤其明显。
                        log.debug(
                            '[pick] %s 候选全部卡在连接层（%s），跳过 HEAD 兜底',
                            host, pick_fails,
                        )
                        # 报错文案要如实说明「没跑兜底」，否则排查时会被误导。
                        last = last or RuntimeError(
                            f'{host} 候选全部连不上（{pick_fails}），未尝试 HEAD 兜底'
                        )
                    else:
                        # ★ 吞吐测速全军覆没时的兜底：退回最便宜的 HEAD 存活检查。
                        #   没有这一步就会出现「20 个候选均未建立会话」的 502，
                        #   而实际上那些 IP 能连、只是在当前网络下测不出速度。
                        log.debug(
                            '[pick] %s 吞吐测速未得出结果，退回 HEAD 存活检查兜底',
                            host,
                        )
                        picked = self._fallback_pick(
                            host, ips, ech_bytes, limit=probe_limit,
                        )
                t_pick_ms = (time.time() - t_pick) * 1000
                if picked is not None:
                    kbps, ip, sess = picked
                    prev = _good_ip.get(host)
                    _good_ip[host] = ip
                    _biz_fail.pop(host, None)
                    if kbps > 0:
                        log.debug(
                            '[learn] %s 学到最优 IP %s（吞吐 %.0fKB/s，上一个: %s）',
                            host, ip, kbps, prev or '无',
                        )
                    else:
                        # 兜底路径：只验了存活，没量出吞吐
                        log.debug(
                            '[learn] %s 兜底选中 IP %s（仅存活检查，未测吞吐，上一个: %s）',
                            host, ip, prev or '无',
                        )
                    log.debug(
                        '[pick] %s 选 IP 耗时 %.0fms（含 %d 个候选并发测吞吐），'
                        '本轮总耗时 %.0fms -> %s',
                        host, t_pick_ms,
                        min(len(ips), probe_limit),
                        (time.time() - t_round) * 1000, ip,
                    )
                    log.debug('[new] 新建 h2 会话 %s (%s)', host, ip)
                    # ★ 快速启动之后，后台把没选的候选也测一遍吞吐：
                    #   找到显著更快的就更新 _good_ip，当前会话空闲回收后生效。
                    rest_ips = [x for x in ips if x != ip]
                    if rest_ips:
                        self._spawn_bg_rank(host, rest_ips, ech_bytes, ip, kbps)
                    _fail_until.pop(host, None)
                    return sess
                last = last or RuntimeError(
                    f'{host} 候选均未能建立会话（吞吐测速 + HEAD 兜底均失败）'
                )
                log.debug(
                    '[pick] %s 第%d轮：%d 个候选全部失败（耗时 %.0fms）',
                    host, round_no + 1, min(len(ips), probe_limit), t_pick_ms,
                )
            if round_no == 0 and ips:
                # 解析成功但探测全失败 → 清缓存重解析（候选可能已过期）
                _ip_cache.pop(host, None)
                log.debug('[learn] %s 首轮全失败，清 IP 缓存重新解析后重试', host)
            elif round_no == 0:
                # 候选为空 = 解析失败：保留缓存，第 2 轮还能命中旧候选
                log.debug('[learn] %s 首轮候选为空（解析失败），保留 IP 缓存供第 2 轮', host)
        # ★ 进入冷却：接下来的请求直接快速失败，不再白等 7~10 秒。
        _fail_until[host] = time.time() + _FAIL_COOLDOWN
        _good_ip.pop(host, None)
        # ★ 保留 _ip_cache（2026-12-09）：冷却结束时若 DoH 仍不可用，
        #   还能用这批旧候选重试，不必干等解析恢复。
        log.debug(
            '[new] %s 两轮全失败，进入 %.0fs 冷却（期间快速失败）',
            host, _FAIL_COOLDOWN,
        )
        # ★ last 可能为空（第 1 轮只是跳过兜底、第 2 轮候选也空的情况），
        #   给个中性描述，避免报出「NoneType: None」。
        last = last or RuntimeError(f'{host} 两轮候选均未建立可用会话')
        # ★ 不要报“共 N 个候选”：实际参与数取决于该域名的解析结果
        #   （linux.do 往往只有 2 个，GitHub 有 10+）。写死 probe_top_n*2
        #   会让人以为试了 20 个，排查时反而被误导。
        raise RuntimeError(
            f'{host} 两轮候选均未建立可用会话: {type(last).__name__}: {last}'
        )

    def _probe(
        self, host: str, sess: _H2Session, timeout: float | None = None,
    ) -> tuple[float, float]:
        '''发一个小范围 GET，确认该 IP 在服务这个域名，并量出真实吞吐。

        返回 (TTFB毫秒, 首块吞吐KB/s)；判失败则抛异常。

        ★ 为什么不用 HEAD：HEAD 只验证到「有响应」这一层。实测同一时刻
          不同 IP 的**下载吞吐**能相差 5.6 倍（255KB/s ~ 1430KB/s），
          而 TCP 延迟却差不多——只看 HEAD 会把页面交给一个慢节点。
        ★ 为什么带 Range 且只读到上限就关流：拿真实的首块吞吐，又不会把
          500KB 页面整个拉下来。服务器忽略 Range 时，读到上限就主动关流
          （reset），同样不会继续下载。
        ★ 为什么取样 64KB 而不是 16KB：16KB 才几个 TCP 段，常常与响应头
          同一批到达，算出来会接近无穷大（实测出现过 16000KB/s 的假值），
          反而把慢 IP 当成快的。64KB 才能把快慢真正拉开。

        判据（保持原逻辑）：
          2xx / 3xx          → 健康
          403 / 404 / 405    → 健康（只是根路径无内容/不允许/需认证）
          400 / 5xx          → **不健康**，抛异常让调用方换下一个
        '''
        sample = 65536
        t0 = time.time()
        # ★ timeout 可覆盖全局值：第 2 轮（兜底）需要更长耐心
        #   （实测 140.82.112.3 的成功耗时 1.96~2.27s，正好卡在 2.0s 边界）
        tmo = self.cfg.probe_timeout if timeout is None else timeout
        resp = sess.request(
            host, '/', 'GET',
            {'range': 'bytes=0-%d' % (sample - 1)}, None,
            timeout=tmo, stream=True,
        )
        status = resp.status
        if status == 400 or status >= 500:
            raise RuntimeError(f'上游返回 {status}（这个 IP 不服务 {host}）')
        # ★ 不要因为 3xx 跨域就判失败。曾试过这条判据，实测会误杀：
        #   raw.githubusercontent.com 的**根路径**本来就 301 -> github.com/，
        #   同一 IP 访问 /owner/repo/branch/file 就是 200。只探 / 无法区分
        #   “根路径合法重定向”和“入口不服务该 host”，反而把可用 IP 全筛没。

        got = 0
        t_ttfb = time.time()
        it = resp.body_iter
        if it is not None:
            try:
                for chunk in it:
                    got += len(chunk)
                    if got >= sample:
                        break
            finally:
                # 显式关流（触发 _iter_body 的 finally -> reset_stream），
                # 不把整页拉完。生成器一定有 close，但类型标注是 Iterator，
                # 这里用 getattr 兼容。
                close = getattr(it, 'close', None)
                if close is not None:
                    close()
        t_end = time.time()

        ttfb_ms = (t_ttfb - t0) * 1000
        if got <= 0:
            # 无正文（301 / 204 等）：量不了吞吐，交给调用方按「未知」处理。
            log.debug(
                '[probe] %s %s status=%s 无正文 TTFB=%.0fms',
                host, sess.ip, status, ttfb_ms,
            )
            return ttfb_ms, 0.0
        if got < 1024:
            # ★ 样本太小（如 avatars 的 302 只有 41 字节）时算出的「吞吐」
            #   毫无意义：41B / 0.1s = 0.4KB/s，拿去算 60KB 的耗时会得到
            #   十几万毫秒，把一个本来能用的 IP 推到排名最后。
            #   这种情况与「无正文」同等对待，交给 _ASSUMED_MIN_KBPS 折算，
            #   它们之间的相对顺序仍按 TTFB 排。
            log.debug(
                '[probe] %s %s status=%s 样本仅 %dB，吞吐不可测 TTFB=%.0fms',
                host, sess.ip, status, got, ttfb_ms,
            )
            return ttfb_ms, 0.0
        wire = max(0.001, t_end - t_ttfb)
        kbps = (got / 1024.0) / wire
        log.debug(
            '[probe] %s %s status=%s %dB 吞吐=%.0fKB/s TTFB=%.0fms',
            host, sess.ip, status, got, kbps, ttfb_ms,
        )
        return ttfb_ms, kbps

    def get(self, host: str, ech_bytes: bytes | None) -> _H2Session:
        '''取一条可用的 h2 会话；没有就（单飞）新建一条。

        流程：先试现有会话 → 没有则拿 per-host 锁 → 锁内再试一次
        （双检，避免等锁期间别人已经建好）→ 仍然没有才真的握手。
        '''
        t0 = time.time()
        with self._lock:
            sess = self._pick_locked(host)
            if sess is not None:
                _log_hit_later(
                    f'pool:{host}',
                    '[pool] %s 直接复用池中会话 ip=%s inflight=%d',
                    host, sess.ip, sess.inflight,
                )
                return sess
        # 需要新建：用 per-host 锁做单飞。
        # 否则 6 个并发请求会各自去握手（400ms × 6），这正是首屏慢的原因。
        with self._new_lock(host):
            with self._lock:
                sess = self._pick_locked(host)
                if sess is not None:
                    log.debug(
                        '[pool] %s 等锁后复用已有会话 ip=%s（等锁 %.0fms）',
                        host, sess.ip, (time.time() - t0) * 1000,
                    )
                    return sess
                alive = [s for s in (self._sessions.get(host) or []) if not s.closed]
                if len(alive) >= self.MAX_SESSIONS_PER_HOST:
                    # 已达上限且都已满流：暂用负载最小的，不再新建
                    if alive:
                        busy = min(alive, key=lambda s: s.inflight)
                        log.debug(
                            '[pool] %s 会话数达上限 %d，复用最空闲的 ip=%s inflight=%d',
                            host, self.MAX_SESSIONS_PER_HOST, busy.ip, busy.inflight,
                        )
                        return busy
            sess = self._new(host, ech_bytes)
            log.debug(
                '[pool] %s 新建会话完成 ip=%s 总耗时 %.0fms（当前池内 %d 条）',
                host, sess.ip, (time.time() - t0) * 1000,
                len([s for s in (self._sessions.get(host) or []) if not s.closed]) + 1,
            )
            with self._lock:
                lst = [s for s in (self._sessions.get(host) or []) if not s.closed]
                lst.append(sess)
                self._sessions[host] = lst[-self.MAX_SESSIONS_PER_HOST :]
            return sess

    def discard(self, sess: _H2Session) -> None:
        with self._lock:
            lst = self._sessions.get(sess.host)
            if lst and sess in lst:
                lst.remove(sess)
        sess.close()

    def drop_host(self, host: str) -> None:
        '''关掉并移除某域名下的所有会话。

        用于「学习记录被剔除」时：如果只删 _good_ip 而不动池子，
        _pick_locked 仍会返回旧 IP 的会话，pool.get 直接命中就绕过了
        _new 的重新学习与预检，请求会继续打在已判定坏掉的 IP 上。
        '''
        with self._lock:
            lst = self._sessions.pop(host, None) or []
        for s in lst:
            s.close()
        if lst:
            log.debug('[learn] %s 已丢弃池中 %d 条会话（跟学习记录一起重学）', host, len(lst))

    def drop_all(self) -> None:
        '''关闭并清空所有域名的会话（锁屏/休眠唤醒后重建）。

        ★ 为什么连池一起丢：休眠后 socket 已经死了，但进程看不到 FIN，
          `_pick_locked` 仍会把它们当成可用会话返回，前几个请求会各等一轮超时。
        '''
        with self._lock:
            sessions = [s for lst in self._sessions.values() for s in lst]
            self._sessions.clear()
        for s in sessions:
            s.close()
        if sessions:
            log.debug('[pool] 已清空全部会话（%d 条）', len(sessions))


_pool: _H2Pool | None = None
_pool_lock = threading.Lock()


def _get_pool(cfg: Config) -> _H2Pool:
    '''取全局会话池（双检锁初始化）。

    预热线程和用户的首个请求可能同时到达，不加锁会各建一个池，
    其中一个（连同已握手的连接）被默默丢弃。
    '''
    global _pool
    if _pool is None:
        with _pool_lock:
            if _pool is None:
                _pool = _H2Pool(cfg)
    return _pool


def _pool_drop_host(host: str) -> None:
    '''丢掉某域名下的全部会话（池未初始化时啥也不做）。

    ★ 为什么需要它：学习记录被剔除时，如果只删 _good_ip 而不动池子，
      _pick_locked 仍会返回旧 IP 的会话，pool.get 直接命中就绕过了
      _new 的重新学习与预检，请求会继续打在已判定坏掉的 IP 上。
    '''
    pool = _pool
    if pool is not None:
        pool.drop_host(host)


def reset_learning() -> None:
    '''清空所有学习状态并丢弃池内会话（锁屏/长空闲唤醒后由 proxy 调用）。

    ★ 休眠/锁屏后缓存与连接都可能已经失效：IP 可能已切、socket 已死、
      ECH 可能刚好过期。与其让第一个请求逐项撞上去，不如一次重建。
    '''
    _good_ip.clear()
    _ip_cache.clear()
    _biz_fail.clear()
    _fail_until.clear()
    pool = _pool
    if pool is not None:
        pool.drop_all()


def warm(
    host: str, cfg: Config, ech_bytes: bytes | None, wait: bool = False,
) -> None:
    '''后台预热一条 h2 会话。

    首次请求的 2 秒里主要花在 DoH 解析 + TCP + ECH 握手。这些不必让
    用户的第一个页面请求来承担——启动后先在后台做好，用户打开页面时
    直接命中已有会话。
    '''

    def _run() -> None:
        # ★ 计时放在这里才有意义：proxy._warm 只等「解析 + ECH」，
        #   真正的「建连 + 握手 + 预检」全在这个线程里。
        t0 = time.time()
        try:
            _get_pool(cfg).get(host, ech_bytes)
            log.debug(
                '[warm] 已预热 %s 的上游连接（握手 %.0fms）',
                host, (time.time() - t0) * 1000,
            )
        except Exception as e:  # noqa: BLE001  预热失败不能影响主流程
            log.debug(
                '[warm] 预热 %s 失败（%.0fms，将在实际请求时重试）：%s',
                host, (time.time() - t0) * 1000, e,
            )

    t = threading.Thread(target=_run, name=f'warm-{host}', daemon=True)
    t.start()
    # ★ wait=True：等握手掌完再返回。给「默认首页」用——浏览器必须在
    #   它的会话已经建好之后才打开，否则首屏还是冷启动。
    #   其他域名保持异步，不阻住预热队列。
    if wait:
        t.join()


def _request_oneshot(
    url_host: str,
    path: str,
    cfg: Config,
    ech_bytes: bytes | None,
    method: str,
    headers: dict[str, str] | None,
    body: bytes | None,
    port: int,
    stream: bool = False,
) -> tuple[UpstreamResponse, str, bool]:
    '''一次性连接（非默认端口时用；不进池）。

    ★ 不支持流式：本函数返回前会关闭连接，stream=True 拿到的 body_iter
      会立即失效。非标端口只用于诊断，调用方不要传 stream。
    '''
    tls, ip, ctx = open_tls(url_host, cfg, ech_bytes, port)
    accepted = ech_effective(tls, url_host) if ech_bytes else False
    try:
        if tls.selected_alpn_protocol() == 'h2':
            sess = _H2Session(url_host, tls, ip, ctx, accepted)
            try:
                return sess.request(
                    url_host, path, method, headers, body, cfg.read_timeout, stream=stream
                ), ip, accepted
            finally:
                sess.close()
        # h1 路径不支持流式：返回完整 body，调用方会自然回退
        return _request_h1(tls, ctx, url_host, path, method, headers, body), ip, accepted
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
    stream: bool = False,
    timeout: float | None = None,
) -> tuple[UpstreamResponse, str, bool]:
    '''发请求：走 h2 会话池（多路复用 + 复用握手）。返回 (响应, IP, ECH 是否生效)。

    stream=True 时，h2 路径返回带 body_iter 的响应（边收边给），
    调用方需要逐块消费；h1 路径与非流式回退时 body_iter 为 None。

    timeout 覆盖默认的 cfg.read_timeout（None = 用默认）。
    ★ 存在的理由：raw 直连需要比 60s 短得多的超时，到点好尽快回落镜像；
      而长轮询站点恰好需要 60s。两条路径的诉求相反，不能共用一个值。
    '''
    if port != 443:
        return _request_oneshot(
            url_host, path, cfg, ech_bytes, method, headers, body, port, stream=stream
        )

    pool = _get_pool(cfg)

    last_err: Exception | None = None
    # ★ 一次调用最多记 1 次失败：下面最多重试 3 次，若不限制，
    #   单次访问就会把 0→1→2 直接逆到剔除阀值，变成「一次失败就换 IP」，
    #   与「连续两次失败才换」的约定不符。
    noted_fail = False
    for attempt in range(1, 4):
        sess: _H2Session | None = None
        try:
            sess = pool.get(url_host, ech_bytes)
            resp = sess.request(
                url_host, path, method, headers, body,
                cfg.read_timeout if timeout is None else timeout,
                stream=stream,
            )
            # ★ 流式请求不能在这里记成功：此时只拿到了响应头，正文还没传。
            #   成败由 _iter_body 在正文真正传完（或失败）时反馈，
            #   否则「HEAD 通但 GET 挂」的坏 IP 永远剔除不了。
            if not stream:
                _note_biz_ok(url_host)
            return resp, sess.ip, sess.ech_ok
        except TimeoutError as e:
            # ★ 超时不重试：Discourse 的长轮询就是故意挂着不返回，
            #   重试 3 次会把 60s 的等待放大成 180s。
            #   但必须丢掉会话：60 秒等不到响应说明这条连接已经不可靠，
            #   留着它会让后续请求继续复用、各耗 60 秒
            #   （实测 github.com 就是这样连着超时一串）。
            #
            # ★ 超时**不**记入业务失败：长轮询（Discourse 的
            #   /message-bus/poll）就是故意挂住不回的，计入就会把好 IP
            #   剔掉。真正的连接故障走下面的 OSError / H2Error 分支。
            if sess is not None:
                pool.discard(sess)
            raise RuntimeError(f'{url_host} 请求超时: {e}') from e
        except (OSError, ssl.SSLError, h2.exceptions.H2Error) as e:
            # 会话可能已坏，丢掉它，下一轮换一条
            last_err = e
            bad_ip = sess.ip if sess is not None else '?'
            if sess is not None:
                pool.discard(sess)
                if not noted_fail:
                    _note_biz_fail(url_host, sess.ip)
                    noted_fail = True
            log.debug(
                '[proxy] %s 第 %d/3 次尝试失败（%s: %s），已丢弃会话 ip=%s',
                url_host, attempt, type(e).__name__, str(e)[:80], bad_ip,
            )
            continue
    raise RuntimeError(f'{url_host} 请求失败（重试后仍失败）: {type(last_err).__name__}: {last_err}')
