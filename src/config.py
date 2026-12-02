'''配置、文件路径、日志、ECH 缓存 —— 整个程序的"地基"。

════════════════════════════════════════════════════════════════════
【本模块负责四件事】
════════════════════════════════════════════════════════════════════
  1. 决定文件放哪（data_dir / log_dir）
  2. 配置日志怎么输出（configure_logging）
  3. 定义所有可调参数（Config）
  4. 获取并缓存 ECH 配置（EchProvider）

════════════════════════════════════════════════════════════════════
【为什么 ECH 配置需要"多级回退"？】
════════════════════════════════════════════════════════════════════

ECH 配置（公钥）是由 DNS 下发的（见 doh.py）。问题是：
  - 国内明文 DNS 会被污染 → 必须用 DoH
  - 私有 DoH 服务经常限流/超时 → 单点不可靠
  - 每次请求都去查一次 → 又慢又容易被封

所以这里设计了四级回退，从快到慢、从省事到兜底：

  ① 内存/磁盘缓存命中      → 最快，不打网络（有效期 1 小时）
  ② 查目标域名自己的 HTTPS 记录 → 正常路径
  ③ 查另一个「共用同一把 CF 公钥」的域名 → 私有 DoH 挂了时的备胎
  ④ 用已经过期的缓存        → 最后兜底，宁可旧也别没有

为什么 ③ 能成立？
Cloudflare 全球边缘共用同一组 ECH 密钥。实测 linux.do 和 jsdelivr.com
下发的 ECHConfigList **逐字节完全相同**。所以万一下不到 linux.do 的，
拿 jsdelivr.com 的也能用。
'''

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import re
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import doh
import ech

log = logging.getLogger(__name__)

# 这两个变量用来缓存路径计算结果。
# 原因：导入模块时会连续调用几次 data_dir()，每次都重新算路径 + 建目录
# 属于纯浪费，缓存起来只算一次。
_data_dir_cache: Path | None = None
_log_dir_cache: Path | None = None

# 域名合法性检查。配置是明文可改的，而 proxy_domains 会直接写进系统 hosts
# 和证书 SAN——一条带换行的“域名”能往 hosts 里注入任意行。所以在入口挡掉。
_DOMAIN_RE = re.compile(
    r'^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
)


def data_dir() -> Path:
    r'''持久数据目录：存证书、配置、ECH 缓存。位置固定为
    %LOCALAPPDATA%\linuxdo-accelerator

    为什么不放 exe 旁边？
      用户希望“绿色”体验：把 exe 放哪，周围都不留东西。
    为什么不放临时目录？
      ★ 关键：证书**必须持久**。
      如果每次启动都生成一套新 CA，系统信任库里那个旧的 CA 就对不上了，
      浏览器会报“证书不受信任”，用户每次开都得重新装一次证书。
      CA 的私钥丢了更麻烦——已安装的证书等于作废。

    %LOCALAPPDATA% 是当前用户私有目录，其他用户默认读不到，
    比放在共享目录里存放私钥更安全。

    为什么目录名用英文（不用中文）：
      中文路径在很多地方会出问题——命令行引用必须加引号、
      部分脚本/工具不会正确处理编码、上传到某些服务时会乱码。
    '''
    global _data_dir_cache
    if _data_dir_cache is not None:
        return _data_dir_cache
    root = Path(os.environ.get('LOCALAPPDATA') or Path.home()) / 'linuxdo-accelerator'
    root.mkdir(parents=True, exist_ok=True)
    _data_dir_cache = root
    return root


def log_dir() -> Path:
    r'''日志目录：%TEMP%\linuxdo-accelerator\logs

    日志只用来排错，没有长期保留的价值，所以放临时区，
    不占用用户的持久空间（系统清理临时文件时一起清掉也无所谓）。
    '''
    global _log_dir_cache
    if _log_dir_cache is not None:
        return _log_dir_cache
    # resolve() 把 Windows 的 8.3 短名（形如 WENFS3~1）还原成完整用户名，
    # 否则日志里打出来的路径用户根本没法直接复制粘贴打开。
    base = Path(os.environ.get('TEMP') or tempfile.gettempdir()).resolve() / 'linuxdo-accelerator'
    d = base / 'logs'
    d.mkdir(parents=True, exist_ok=True)
    _log_dir_cache = d
    return d


# 全局 verbose 开关。
# 为什么用全局变量而不是参数传递？
# 因为程序"双击 → 提权 → 新进程重新配置日志"时，新进程拿不到原始命令行参数，
# 只能通过模块级状态把"要不要详细日志"这个意图传递下去。
_verbose = False


def set_verbose(on: bool) -> None:
    '''记录"是否要详细日志"这个全局开关。'''
    global _verbose
    _verbose = on


def is_verbose() -> bool:
    '''读取全局 verbose 开关（供重新配置日志时使用）。'''
    return _verbose


class _AsyncConsoleStream:
    '''把控制台写入丢给后台线程，写阻塞不再传染给调用方。

    【为什么必须有这一层】
    Windows 控制台有个经典行为：只要用户在窗口里拖选文字（复制日志），
    所有往控制台的写入都会阻塞，直到取消选择。而 logging 的 handler
    带锁，第一个线程卡在 WriteConsole 上，后面所有写日志的线程就在
    这把锁上排队——转发的 worker 全部僵死，页面跟着卡住。
    实测过一次卡 52 分钟：13 个 worker 在同一毫秒才被放出来。

    这层只保证「日志不会卡住业务线程」：入队是非阻塞的，队列满了就
    丢日志（丢日志远好过卡死页面）。
    '''

    def __init__(self, target, maxsize: int = 8192) -> None:
        self._target = target
        self._queue: queue.Queue = queue.Queue(maxsize)
        self._closed = False
        # 已入队但还没写完的条数。退出前靠它判断“积压写完了没”，
        # 比 queue.empty() 可靠（empty() 的文档明确说仅供调试参考）。
        self._inflight = 0
        self._inflight_lock = threading.Lock()
        self._idle = threading.Event()
        self._idle.set()
        self._thread = threading.Thread(
            target=self._run, name='console-writer', daemon=True
        )
        self._thread.start()

    def write(self, text: str) -> int:
        if self._closed:
            return 0
        # 入队和计数必须在同一临界区：否则写线程可能就在“入队成功”和
        # “计数 +1”之间把这行写完并减到 0，紧接着的 +1 会让 drain()
        # 白等到超时（日志早已写完，却还是多等一秒）。
        with self._inflight_lock:
            try:
                self._queue.put_nowait(text)
            except queue.Full:
                # 控制台卡太久导致积压：宁可丢，也不能阻塞业务线程
                return len(text)
            self._inflight += 1
            self._idle.clear()
        return len(text)

    def flush(self) -> None:
        # 真正的 flush 在写线程里做。这里必须保持非阻塞：
        # StreamHandler 每写一行都会调一次 flush。
        return None

    def drain(self, timeout: float = 1.0) -> None:
        '''尽力把已入队的日志写完，最多等 timeout 秒。

        写线程是 daemon 的：解释器退出时会直接杀掉它，不 drain 的话
        最后几行（比如“正在停止…”）就丢了。控制台若正卡在选中状态，
        这里等到 timeout 就放弃——慢一点退出总比退不掉好。
        '''
        self._idle.wait(timeout)

    def close(self) -> None:
        '''停止写线程。短暂等积压写完，避免重配日志时丢内容。'''
        if self._closed:
            return
        self._closed = True
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass  # 队满时哨兵进不去，写线程还有 _closed 兜底
        # 只等一小会儿：目标流若正被控制台选中卡住，绝不能拖住调用方
        self._thread.join(timeout=0.3)

    def _run(self) -> None:
        while True:
            try:
                text = self._queue.get(timeout=0.5)
            except queue.Empty:
                # 哨兵可能因队满没插进去，靠这个分支退出
                if self._closed:
                    return
                continue
            if text is None:
                return
            try:
                try:
                    self._target.write(text)
                    self._target.flush()
                except UnicodeEncodeError:
                    # 某行含目标流编不了的字符（io 文档：文本流写入可能抛
                    # UnicodeEncodeError；sys.stdout 的 errors 默认是 strict）。
                    # 只丢这一行，不能因为一行就把整个控制台日志永久关掉。
                    continue
                except Exception:  # noqa: BLE001
                    # 目标流不可用（控制台被关）：标记关闭并退出，
                    # 让后续日志直接丢弃，而不是无限积压。
                    self._closed = True
                    return
            finally:
                # 无论成功、丢弃还是关闭，都要把这条从计数里消掉，
                # 否则 drain() 会一直等到超时。
                self._done()

    def _done(self) -> None:
        with self._inflight_lock:
            self._inflight -= 1
            if self._inflight <= 0:
                self._inflight = 0
                self._idle.set()


def drain_console(timeout: float = 1.0) -> None:
    '''把积压的控制台日志写完（退出前调一次）。

    只处理控制台那一路：文件 handler 是同步写的，进程退出时
    logging.shutdown() 自己会 flush。
    '''
    for handler in list(logging.getLogger().handlers):
        stream = getattr(handler, 'stream', None)
        if isinstance(stream, _AsyncConsoleStream):
            stream.drain(timeout)


def configure_logging(
    verbose: bool = False,
    console_stream=None,
    detailed_console: bool = False,
) -> None:
    '''配置日志：一次调用，配出两套不同用途的输出。

    ═══════════════════════════════════════════════════════════════
    【核心思路：一条日志，两种读者】
    ═══════════════════════════════════════════════════════════════

    控制台 → 给普通用户看：只要知道"现在在干嘛、成没成功"
    文件   → 给排错用：    出问题时能定位到"哪一行、哪个线程"

    实现靠的是 logging 的分级过滤：

        root 的级别设为 DEBUG（最宽）
              ↓ 把日志分发给下面两个 handler
        ┌─────────────┴─────────────┐
        控制台 handler              文件 handler
        level = INFO                level = DEBUG
        （-v 时才降到 DEBUG）        （全部收）
        格式：14:23:11  消息          格式：2026-12-01 14:23:11.482 INFO [proxy:259] (Thread-1) 消息

    这样一来，代码里只要写 log.debug(...) 写技术细节，它自然只进文件；
    写 log.info(...) 写用户关心的状态，两处都能看到。
    不需要维护两套日志调用。

    detailed_console=True 时控制台改用与文件相同的详细格式（开发模式用），
    这样父进程 tail 出来的子进程日志与父进程自己的输出风格一致。

    ═══════════════════════════════════════════════════════════════
    【为什么这个函数可以被重复调用？】
    ═══════════════════════════════════════════════════════════════
    打包成 windowed 程序时，初始没有控制台（输出被丢进 null）。
    等真正要跑代理时，程序会 AllocConsole() 现开一个窗口，
    那时就需要把日志**重新绑定**到新的控制台流上。
    所以这个函数每次都会先清空旧 handler，再按新参数重建。
    '''
    import logging.handlers

    log.debug(
        'configure_logging: 开始配置日志（控制台输出=%s 详细格式=%s 调试模式=%s）',
        console_stream is not None, detailed_console, verbose,
    )

    root = logging.getLogger()

    # ① 先拆掉所有旧 handler（重复调用时不拆会重复输出）
    for h in list(root.handlers):
        root.removeHandler(h)
        # 旧的控制台异步流要一起收掉，否则重新配置日志会漏一个写线程
        stream = getattr(h, 'stream', None)
        if isinstance(stream, _AsyncConsoleStream):
            stream.close()
        try:
            h.close()
        except Exception:  # 旧 handler 关不掉也不影响新配置，忽略
            pass

    # ② root 级别放到最宽。真正的过滤交给下面各个 handler 自己做。
    #    如果这里设成 INFO，那 log.debug() 在 root 这一层就被丢弃了，
    #    文件 handler 也就收不到 DEBUG 日志了。
    root.setLevel(logging.DEBUG)

    # ③ 控制台 handler（用户视角）
    #    console_desc 只为下面「写进文件」的那条日志服务：
    #    控制台 handler 自己的级别是 INFO，在文件 handler 装好之前打 DEBUG 会两头丢掉。
    console_desc = '未启用（日志只落文件）'
    if console_stream is not None:
        # ★ 必须包成异步的：控制台被选中文字时写入会阻塞，同步写会把
        #   所有转发 worker 一起拖死（见 _AsyncConsoleStream 的说明）。
        if not isinstance(console_stream, _AsyncConsoleStream):
            console_stream = _AsyncConsoleStream(console_stream)
        ch = logging.StreamHandler(console_stream)
        if detailed_console:
            # 开发模式：控制台也用文件那套详细格式。
            # 因为此时父进程还在 tail 子进程的日志文件，tail 出来的是详细格式，
            # 如果父进程自己的输出是简短格式，同一屏里就两种风格，很割裂。
            ch.setFormatter(
                logging.Formatter(
                    '%(asctime)s.%(msecs)03d %(levelname)-7s [%(name)s:%(lineno)d] (%(threadName)s) %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S',
                )
            )
            ch.setLevel(logging.DEBUG)
        else:
            ch.setFormatter(logging.Formatter('%(asctime)s  %(message)s', datefmt='%H:%M:%S'))
            # 默认只到 INFO；加 -v 才降到 DEBUG 显示技术细节
            ch.setLevel(logging.DEBUG if verbose else logging.INFO)
        root.addHandler(ch)
        console_desc = f'level={logging.getLevelName(ch.level)} detailed={detailed_console}'

    # ④ 文件 handler（排错视角）
    try:
        fh = logging.handlers.RotatingFileHandler(
            log_dir() / 'accelerator.log',
            maxBytes=2_000_000,  # 单文件 2MB
            backupCount=3,       # 最多留 3 个历史文件（.1 .2 .3）
            encoding='utf-8',
        )
        # 格式里的占位符含义：
        #   %(asctime)s.%(msecs)03d → 时间 + 三位毫秒
        #   %(levelname)-7s          → 级别（左对齐补空格，便于肉眼对齐）
        #   %(name)s:%(lineno)d      → 模块名:行号，出问题直接跳转
        #   %(threadName)s           → 线程名，并发问题一眼看出是哪个连接
        fh.setFormatter(
            logging.Formatter(
                # ① pid 是必需的：开发态下父进程（tail）与提权子进程会同时写这一个文件，
                #    没有 pid 就分不清哪行来自谁（排查时最容易误判的地方）。
                # ② 控制台格式不加 pid：那一路只给用户看，越简洁越好。
                '%(asctime)s.%(msecs)03d %(levelname)-7s pid=%(process)d [%(name)s:%(lineno)d] (%(threadName)s) %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S',
            )
        )
        fh.setLevel(logging.DEBUG)
        root.addHandler(fh)
        log.debug(
            'configure_logging: 文件日志已就绪（路径=%s 级别=DEBUG 单文件2MB 保留3份）',
            log_dir() / 'accelerator.log',
        )
        # ★ 控制台 handler 的级别只能到这里才能记:之前打的话，
        #   文件 handler 还没装，而控制台 handler 自己是 INFO，DEBUG 会被过滤，
        #   结果这条日志两头都落不下。
        log.debug('configure_logging: 控制台日志 %s', console_desc)
    except OSError as e:
        # 日志写不了（目录只读、磁盘满）不应该让整个程序起不来
        log.debug('configure_logging: 无法创建日志文件（%s: %s），本次只有控制台输出',
                  type(e).__name__, e)

    # ⑤ 一个 handler 都没有时，加个"黑洞"handler 避免 logging 报警告
    if not root.handlers:
        root.addHandler(logging.NullHandler())

    # ⑥ 压制第三方库的噪音。
    # h2/hpack 在 DEBUG 级别会逐字节打印帧内容，一次请求几千行，
    # 把我们要看的日志全冲没了。
    logging.getLogger('hpack').setLevel(logging.WARNING)
    logging.getLogger('h2').setLevel(logging.WARNING)


def milestone(step: int, total: int, stage: str, **kv) -> None:
    '''启动链路里程碑（DEBUG，只进文件，不打扰用户）。

    格式固定为 `启动里程碑 <step>/<total> <阶段>: k=v k=v`，
    目的是排查时一条 grep 就能把整条启动链按顺序串起来：

        Select-String accelerator.log -Pattern '启动里程碑'

    失败步骤同样记录（ok=False 加原因），所以能直接看出卡在哪一步。
    '''
    detail = ' '.join(f'{k}={v}' for k, v in kv.items())
    log.debug('启动里程碑 %d/%d %s: %s', step, total, stage, detail)


# 这两个路径是模块级常量：一导入 config 就确定下来。
CONFIG_PATH = data_dir() / 'config.json'
CACHE_PATH = data_dir() / 'ech-cache.json'


@dataclass
class Config:
    '''所有可调参数。

    用 dataclass 是为了自动获得"构造函数 + 默认值 + 转字典"，
    省掉手写一堆 __init__。
    '''

    # ── DNS 相关 ────────────────────────────────────────────────
    # 多个 DoH 服务器，按顺序尝试。第一个不行就用第二个……
    # 默认这个是第三方提供的私有 DoH（比公共 DoH 更不容易被限流）。
    doh_endpoints: list[str] = field(
        default_factory=lambda: ['https://aaa.ddd.oaifree.com/query-dns']
    )
    # 备用域名：当目标域名的 ECH 配置拿不到时，改问这个域名。
    # 前提是它和目标域名共用同一把 Cloudflare 公钥（见模块顶部的解释）。
    ech_fallback_domain: str = 'jsdelivr.com'

    # ── 镜像重写 ──────────────────────────────────────────
    # raw.githubusercontent.com 是个例外：它没有 ECH，SNI 又被真封（所有 IP 都 RST），
    # 没有任何绕过手段。但 jsDelivr 提供同样的仓库文件，且能直连：
    #   raw:  /用户/仓库/分支/路径
    #   jsD:  /gh/用户/仓库@分支/路径
    # 所以代理层把它重写过去。按顺序尝试，前面的不行就用后面的。
    # 实测三个入口均可用；testingcf 是 jsDelivr 专门给国内用户的 CF 入口。
    raw_mirrors: list[str] = field(
        default_factory=lambda: [
            'testingcf.jsdelivr.net',
            'gcore.jsdelivr.net',
            'fastly.jsdelivr.net',
        ]
    )

    # ── 要接管哪些域名 ──────────────────────────────────────────
    # 本工具只处理这些站点，其余流量完全不碰。
    #
    # ★ hosts 是**精确匹配**，不支持通配符。matches() 虽然是后缀匹配，
    #   但 hosts 里只写这里列出的域名本身——子域（www.linux.do、
    #   avatars.githubusercontent.com …）不会被指向本地代理，
    #   需要单独列出来才会生效。
    #
    # 【三种加速原理共存】
    # ① linux.do / idcflare.com：在 Cloudflare 上，有 ECH
    #    → 走 ECH 加密隧道（伪装 SNI）
    # ② GitHub 系：没有 ECH（托管在 Fastly），但实测**只被 DNS 污染，
    #    SNI 没被封**，所以只需先用 DoH 拿到真实 IP，再用明文 SNI 直连。
    # ③ raw.githubusercontent.com：既无 ECH、SNI 又被封，直连必失败，
    #    所以在转发前把 URL 重写到 jsDelivr 镜像（见 proxy._rewrite_mirror）。
    #
    # 注意：githubusercontent.com / githubassets.com 只覆盖父域本身，
    # 它们常见的子域（avatars / objects / camo 等）必须单独列出才生效。
    # 下面的 GitHub 子域清单是对照 FastGithub / Watt Toolkit 的加速范围列的，
    # 每个都经 DoH 实测确认有 A 记录（2026-12 快照）。
    proxy_domains: list[str] = field(
        default_factory=lambda: [
            # ── linux.do 家族（走 ECH）──
            'linux.do',
            # linux.do 的常用子域（hosts 不会自动覆盖子域，必须单列）
            'connect.linux.do',
            'go.linux.do',
            'lottery.linux.do',
            'webmail.linux.do',
            'nav.linux.do',
            'wiki.linux.do',
            'cdk.linux.do',
            'rate.linux.do',
            'check.linux.do',
            'hub.linux.do',
            '2048.linux.do',
            'status.linux.do',
            # ── idcflare 家族 ──
            'idcflare.com',
            'connect.idcflare.com',
            # ── GitHub 主域与常用子域 ──
            'github.com',
            'api.github.com',
            'codeload.github.com',
            'gist.github.com',
            'uploads.github.com',
            'alive.github.com',
            'live.github.com',
            'central.github.com',
            'collector.github.com',
            'githubstatus.com',
            'api.githubcopilot.com',
            'ghcr.io',
            # GitHub 包管理（npm / maven / nuget / rubygems）
            'npm.pkg.github.com',
            'maven.pkg.github.com',
            'nuget.pkg.github.com',
            'rubygems.pkg.github.com',
            # ── GitHub 静态资源（托管在 Fastly 185.199.x）──
            'githubassets.com',
            'github.githubassets.com',
            'githubusercontent.com',
            'avatars.githubusercontent.com',
            'objects.githubusercontent.com',
            'camo.githubusercontent.com',
            'raw.githubusercontent.com',
            'user-images.githubusercontent.com',
            'private-user-images.githubusercontent.com',
            'media.githubusercontent.com',
            'render.githubusercontent.com',
            'desktop.githubusercontent.com',
            'cloud.githubusercontent.com',
            'gist.githubusercontent.com',
            'marketplace.githubusercontent.com',
            'github-registry-files.githubusercontent.com',
            'pkg-containers.githubusercontent.com',
            'copilot-proxy.githubusercontent.com',
        ]
    )

    # ── 本地监听 ────────────────────────────────────────────────
    # 为什么不监听 127.0.0.1？
    # 因为大量本地软件都用 127.0.0.1:443，容易抢端口。
    # 127.x.x.x 整段都是本机回环地址，随便挑一个不常用的即可。
    listen_host: str = '127.211.73.84'
    listen_port: int = 443
    # hosts 里要把域名指向哪个 IP。留 None 表示直接用 listen_host。
    hosts_ip: str | None = None

    # ── 缓存与超时 ──────────────────────────────────────────────
    # ECH 配置缓存多久（秒）。CF 不常换密钥，1 小时足够，
    # 又不至于太久导致密钥轮换后还用旧的。
    ech_cache_ttl: int = 3600
    # 建立 TCP + TLS 握手的超时（秒）
    # ★ 从 10 降到 3：实测候选 IP 里将近一半根本不通，而连接超时
    #   是串行等特——一个坏 IP 等 10 秒，用户就是“页面卡住”。
    #   现在解析阶段已经按延迟排过序，3 秒足够让正常 IP 建连
    #   （实测最快 60ms、最慢可用 IP 约 1.3s）。
    connect_timeout: float = 3.0

    # ── h2 预检 ──────────────────────────────────────────────────
    # 新建 h2 会话后先发一个 HEAD / 确认这个 IP 真的在服务该域名。
    # 实测存在「TCP/TLS 都通但 HTTP 不响应」的半死 IP（如 140.82.113.4：
    # TLS 469ms 成功，h2 请求 4 秒超时），open_tls 只验证到 TLS 层挑不出来，
    # 一旦选中就会卡到 read_timeout（60 秒），用户看到的是页面一直转。
    probe_timeout: float = 3.0   # 单个候选的预检超时（秒）
    probe_max_tries: int = 3     # 最多换几个候选（每个要付一次 TCP+TLS+HEAD）

    # ── GitHub 候选 IP ────────────────────────────────────────
    # 除了 DoH 解析，还会从 GitHub 官方 meta API 拉 IP 段（权威），
    # 失败时退回内置段表。三方互为兜底，任一方挂掉不影响其他。
    # 注意：meta API 匿名限流 60 次/小时，所以默认带 24 小时缓存。
    github_meta_enabled: bool = True
    github_meta_ttl: int = 86400   # meta 结果缓存时长（秒）
    github_meta_max: int = 16      # meta 结果最多取这么多个候选
    # meta 整个拉取流程的超时（秒）：含 DoH 解析 api.github.com + HTTP 请求 /meta。
    # ★ 为什么单独设而不复用 connect_timeout：meta 只是三方之一，
    #   内置段表已覆盖主要 Azure 段，它超时了不影响可用性。
    #   实测正常情况 0.4 秒就返回，2 秒已经足够宽松；
    #   而 connect_timeout（3 秒）× 2 个 IP + DoH 解析会把首次解析拖到 10 秒以上。
    github_meta_timeout: float = 1.5
    max_candidates: int = 16       # 单个域名的候选 IP 总数上限（控制测速耗时）
    # 测速排序的总预算（秒）：所有候选全并发，超时未回的按不可用排最后。
    # 从 1.5 降到 1.0：实测可用 IP 都在 300ms 内返回，1 秒足够区分快慢。
    rank_timeout: float = 1.0
    # 读响应的超时（秒）。★ 必须比握手超时大：
    # Discourse 的"长轮询"（用于实时推送新帖）会故意挂几十秒不返回，
    # 给短了这些请求全会失败，页面看起来就是"卡住"。
    read_timeout: float = 60.0

    # ── 安全 ────────────────────────────────────────────────────
    # 是否校验上游（Cloudflare）的证书。
    # 参考项目为了"能连上"直接关掉了校验，但那等于放弃了对中间人的防护。
    # 本项目保持开启：ECH 生效时 CF 返回的是 linux.do 的真实证书，能正常通过。
    verify_upstream: bool = True

    # ── 进程控制 ────────────────────────────────────────────────
    # 本地控制端口。一个端口身兼两职：
    #   1) 单实例锁：第二次双击时，能连上就说明已有实例在跑
    #   2) 停止通道：向它发指令，让常驻进程自己还原 hosts 并退出
    #      （这样"关闭"不需要再弹一次管理员授权）
    control_port: int = 47823

    @property
    def hosts_target(self) -> str:
        '''hosts 里该写哪个 IP：优先 hosts_ip，没配就用监听地址。

        ★ 0.0.0.0 / :: 是「监听所有接口」的意思，不能当 hosts 的目标地址用。
        真写进 hosts 的话浏览器连不上（Windows 不接受 0.0.0.0 作为目的地址），
        表现为「开了加速但所有站点打不开」。
        监听 0.0.0.0 时浏览器走 127.0.0.1 依然能连上（本地接口也在监听范围内）。
        '''
        ip = self.hosts_ip or self.listen_host
        if ip in ('0.0.0.0', '::', ''):
            return '127.0.0.1'
        return ip

    def matches(self, host: str) -> bool:
        '''判断某个域名是否归本工具管。

        用后缀匹配而不是全等，这样配了 linux.do 也能覆盖 onedrive.linux.do。
        但要小心：必须要求 host 等于规则本身，或者以「.规则」结尾，
        否则 "notlinux.do" 这种恶意域名也会被误判命中。
        '''
        host = host.lower().rstrip('.')
        return any(
            host == d or host.endswith('.' + d)
            for d in (x.lower() for x in self.proxy_domains)
        )


def domain_groups(domains: list[str]) -> list[tuple[str, list[str]]]:
    '''按「最短父域名」把域名分组，只用于日志展示。

    linux.do 的所有子域归到 linux.do，idcflare.com 的子域归到 idcflare.com，
    github 系三个域名互为独立（没有共同父域名），各成一组。
    '''
    if not domains:
        return []
    groups: dict[str, list[str]] = {}
    for d in domains:
        # 取「能覆盖 d 的最短域名」当组名：
        # 否则 connect.linux.do 会被归到自己名下，日志里就成了两组。
        parent = min(
            (p for p in domains if d == p or d.endswith('.' + p)), key=len
        )
        groups.setdefault(parent, []).append(d)
    return list(groups.items())


def load_config(path: Path | None = None) -> Config:
    '''读取配置文件；文件不存在或损坏时用默认值并重写一份。

    ★ 为什么每个字段都要校验类型？
      配置文件是明文 JSON，用户可以手改。手改出错很常见，比如：
        "listen_port": "443"     ← 写成字符串
        "proxy_domains": []      ← 清空了
      如果不校验：
        - 字符串端口会一路传到 socket.bind() 才炸，报错信息还很难懂
        - 空域名列表会让代理"一个域名都不接管"，用户以为程序坏了
      所以这里在入口就挡住，并留下一条 warning 提示用户。
    '''
    p = path or CONFIG_PATH
    try:
        raw = json.loads(p.read_text('utf-8'))
        if not isinstance(raw, dict):
            raise ValueError('配置内容不是 JSON 对象')
    except (OSError, ValueError):
        # 文件不存在 / 损坏 / 不是对象 → 全部走重建默认配置
        cfg = Config()
        save_config(cfg, p)
        return cfg

    known = {f for f in Config.__dataclass_fields__}
    defaults = Config()
    values: dict[str, object] = {}

    for k, v in raw.items():
        if k not in known:
            continue  # 不认识的字段直接忽略（兼容旧版本配置）
        default = getattr(defaults, k)

        if default is None:
            # 可选字段（当前只有 hosts_ip: str | None）：允许 null 或字符串。
            # 不校验的话，写成数字/列表会一路传到 hosts 写入与证书 SAN
            if v is not None and not isinstance(v, str):
                log.warning('配置项 %s 的值不合理，已忽略（保留默认）', k)
                continue
        else:
            if isinstance(default, bool):
                # ★ bool 必须单独判断：Python 里 True/False 也是 int，
                #   如果按 int 判断，"verify_upstream": 1 会被当成合法值。
                ok = isinstance(v, bool)
            elif isinstance(default, float):
                # 浮点字段允许传整数（30 和 30.0 等价）
                ok = isinstance(v, (int, float)) and not isinstance(v, bool)
            elif isinstance(default, list):
                # 必须是非空的字符串列表：空列表会让程序什么都不接管
                ok = (
                    isinstance(v, list)
                    and bool(v)
                    and all(isinstance(x, str) for x in v)
                )
            else:
                ok = isinstance(v, type(default))

            if not ok:
                log.warning('配置项 %s 的值不合理，已忽略（保留默认）', k)
                continue

        values[k] = v

    # ★ 接管的域名还要过一道合法性检查。它们会被写进系统 hosts，
    # 也会进证书 SAN；不合法的项（含换行、空格、通配符）必须挡掉。
    raw_domains = values.get('proxy_domains')
    if isinstance(raw_domains, list):
        clean: list[str] = []
        for d in raw_domains:
            t = d.strip().lower().rstrip('.')
            if _DOMAIN_RE.match(t):
                clean.append(t)
            else:
                log.warning('配置项 proxy_domains 含非法域名，已忽略：%r', d)
        if clean:
            values['proxy_domains'] = clean
        else:
            values.pop('proxy_domains')

    cfg = Config(**values)  # type: ignore[arg-type]

    # ★ 默认接管的域名始终生效。
    # 配置文件一旦生成就不会被默认值覆盖。如果新版本增加了要接管的域名
    # （比如后来加的 GitHub 系列），老用户的 config.json 里没有，那些域名
    # 就永远不会被接管，本地证书也不会包含它们（导致证书域名不符）。
    # 这里做一次内存合并，不写回文件，保证升级后立即生效。
    for d in defaults.proxy_domains:
        if d not in cfg.proxy_domains:
            cfg.proxy_domains.append(d)

    return cfg


def save_config(cfg: Config, path: Path | None = None) -> None:
    '''把配置写成 JSON 文件（带缩进，用户手工编辑时看得清）。'''
    p = path or CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(cfg), indent=2, ensure_ascii=False), 'utf-8')


class EchProvider:
    '''负责拿到某个域名的 ECH 配置，并处理缓存与各种回退。

    一次 get() 的完整决策顺序：

        缓存有效？ ──是──→ 直接用（0 次网络请求）
            │否
            ↓
        查目标域名的 HTTPS 记录 ──成功──→ 存缓存并返回
            │失败
            ↓
        查备用域名（共用 CF 公钥） ──成功──→ 存缓存并返回
            │失败
            ↓
        有旧缓存吗？ ──有──→ 用过期的旧值（聊胜于无）
            │没有
            ↓
        返回 (None, 失败原因)
    '''

    def __init__(self, cfg: Config, cache_path: Path | None = None) -> None:
        self.cfg = cfg
        self.cache_path = cache_path or CACHE_PATH
        # 内存里的缓存字典：{域名: {ech: base64字符串, expires: 时间戳, ...}}
        self._cache: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        '''启动时从磁盘读入缓存（这样重启后不用重新查）。

        ★ 必须校验顶层是 dict：缓存文件是明文，用户可能手改或写坏。
          以前只吞 JSONDecodeError，文件内容是 `[]` 时
          self._cache.get() 会抛 AttributeError，而调用点不在
          _fetch_upstream 的 try 里，结果每个请求都 500，
          只能手动删缓存文件才能恢复。
        '''
        if self.cache_path.exists():
            try:
                data = json.loads(self.cache_path.read_text('utf-8'))
            except (json.JSONDecodeError, OSError):
                data = {}
            self._cache = data if isinstance(data, dict) else {}

    def _save(self) -> None:
        '''把缓存写回磁盘。写失败不影响运行（内存里还有）。'''
        try:
            self.cache_path.write_text(json.dumps(self._cache, indent=2), 'utf-8')
        except OSError:
            pass

    def _cached(self, host: str) -> bytes | None:
        '''查内存缓存。命中且未过期才返回，否则返回 None。

        返回值有三种含义：
          None  = 没有缓存（或已过期）→ 需要去查
          b''   = 缓存了「这个域名确实没有 ECH」→ 不用再查
          bytes = 真的 ECH 配置
        '''
        item = self._cache.get(host)
        # 条目也必须是 dict：单个域名的缓存值坏了不影响其他域名
        if not isinstance(item, dict):
            return None
        if time.time() > item.get('expires', 0):
            log.debug('ECH 缓存 %s 已过期', host)
            return None
        if item.get('negative'):
            log.debug('ECH 否定缓存命中 %s（确认无 ECH）', host)
            return b''
        try:
            # 缓存里存的是 base64 文本，解码回原始字节
            raw = base64.b64decode(item['ech'])
            log.debug('ECH 缓存命中 %s', host)
            return raw
        except (KeyError, TypeError, ValueError):
            # 缓存内容坏了 → 当作没有，重新去查
            return None

    def _store_negative(self, host: str) -> None:
        '''缓存「该域名确实没有 ECH」这个否定结果。

        ★ 为什么必须缓存否定结果：
          GitHub 系域名都没有 ECH，如果不缓存，每个请求都要花 ~600ms
          去问一次 DoH 才能确认“还是没有”，一个页面几十个资源就是几十秒，
          而且会把私有 DoH 打到限流。

        否定结果的 TTL 取得短一些（最多 10 分钟）：
        站点以后可能启用 ECH，或者之前只是 DoH 临时返回了空。
        '''
        self._cache[host] = {
            'negative': True,
            'expires': time.time() + min(self.cfg.ech_cache_ttl, 600),
            # float → int 截断存成整数秒；不会抛 ValueError（只有 int('abc') 才会）
            'fetched_at': int(time.time()),
        }
        self._save()

    def _store(self, host: str, raw: bytes) -> None:
        '''把 ECH 配置写入缓存并落盘。

        为什么要 base64？因为 ECH 是二进制，JSON 存不了裸字节，
        base64 是"把二进制转成安全文本"的通用做法。
        '''
        self._cache[host] = {
            'ech': base64.b64encode(raw).decode(),
            'expires': time.time() + self.cfg.ech_cache_ttl,
            'fetched_at': int(time.time()),  # 记录抓取时间，便于人工排查（float→int 不会抛错）
        }
        self._save()

    def get(self, host: str, use_cache: bool = True) -> tuple[bytes | None, str]:
        '''获取 ECH 配置。

        返回：(ECHConfigList 原始字节, 来源说明)
        拿不到时返回 (None, 失败原因) —— 调用方据此判断要不要继续。

        use_cache=False 用于强制刷新（例如 `ech --refresh`）。
        '''
        # ── 第 ① 级：缓存 ──────────────────────────────────────
        if use_cache:
            hit = self._cached(host)
            if hit is not None:
                if not hit:
                    # b'' = 缓存了「确认无 ECH」的否定结果
                    return None, f'{host}(缓存:无 ECH)'
                return hit, f'{host}(缓存)'

        # ── 第 ② 级：直接问目标域名 ────────────────────────────
        # 注意 try/except/else 这个组合：
        #   try 正常走完（没抛异常）→ 执行 else
        #   抛异常 → 执行 except
        # 没有这两种中的任何一种情况是"不可能"的，所以 detail 一定被赋值。
        queried_ok = False
        try:
            log.debug('DoH 查询 %s 的 HTTPS RR', host)
            rec = doh.https_record(host, self.cfg.doh_endpoints)
            queried_ok = True
            if rec and rec.ech:
                self._store(host, rec.ech)
                log.debug('取得 %s 的 ECH 配置（%dB）', host, len(rec.ech))
                return rec.ech, host
            # ★ 查询成功但确实没有 ECH → 缓存这个否定结果。
            # 不缓存的话，GitHub 每个请求都要重查 DoH（~600ms/次）。
            self._store_negative(host)
            detail = '目标域名没有 HTTPS 记录' if rec is None else '目标域名声明不使用 ECH'
        except (RuntimeError, OSError, ValueError) as e:
            # 只取最后一行的原因，并把换行压成空格 ——
            # 否则一条异常会在日志里散成好几行，破坏“一行一条”的结构。
            detail = str(e).splitlines()[-1] if str(e) else type(e).__name__
            log.debug('DoH 查询 %s 失败: %s', host, ' '.join(str(e).split())[:200])

        # ── 第 ③ 级：问备用域名（共用 CF 公钥）────────────────
        fb = self.cfg.ech_fallback_domain
        if not queried_ok and fb and fb != host:
            log.debug('尝试共享密钥回退: %s', fb)
            try:
                rec = doh.https_record(fb, self.cfg.doh_endpoints)
                if rec and rec.ech:
                    # 注意：这里把这个配置存成 host 的缓存。
                    # 前提是两者共用同一把密钥——本模块开头已验证过。
                    self._store(host, rec.ech)
                    return rec.ech, f'{fb}(共享密钥回退)'
            except (RuntimeError, OSError, ValueError) as e:
                detail += f'; 回退也失败: {type(e).__name__}'
                log.debug('回退域名 %s 也失败: %s', fb, e)

        # ── 第 ④ 级：过期缓存兜底 ──────────────────────────────
        # 前面全失败了。手头如果有旧配置，宁可用旧的也别让程序彻底没法工作。
        # 风险：如果 CF 已经轮换密钥，旧配置可能被拒（握手失败），
        #       但那只影响"这次连不上"，不会造成更坏的后果。
        stale = self._cache.get(host)
        if stale:
            try:
                return base64.b64decode(stale['ech']), f'{host}(过期缓存兜底)'
            except (KeyError, TypeError, ValueError):
                pass

        return None, detail

    def describe(self, host: str) -> str:
        '''把某域名的 ECH 配置拼成一行可读文本（供 `ech` 命令展示）。'''
        raw, src = self.get(host)
        if not raw:
            return f'{host}: 未取得 ECH 配置（{src}）'
        try:
            cfg = ech.parse_best(raw)
        except ValueError as e:
            # 解析失败也只是显示问题，不应该让命令崩掉
            return f'{host} <- {src}: {len(raw)}B 解析失败（{e}）'
        return f'{host} <- {src}: {cfg.describe() if cfg else f"{len(raw)}B 无可用的 ECH 配置"}'
