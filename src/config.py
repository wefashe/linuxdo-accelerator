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

import functools
import logging
import logging.handlers
import os
import queue
import shutil
import sys
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import doh
import ech

log = logging.getLogger(__name__)

# ── 版本号：唯一手工修改点是 `pyproject.toml` ──────────────────────
# 源码运行：直读仓库根的 pyproject.toml；
# 打包运行：exe 里没有 pyproject，改读 exe 自身的版本资源（其值由
#   LinuxDo加速器.spec 在打包时从 pyproject 同步进 version_info.txt）。
# 两边都不需要手工改第二处。


# 版本读取失败时的回退：项目初始版本（而不是 'unknown'，避免界面/日志出现 vunknown）。
APP_VERSION_FALLBACK = '0.1.0'


@functools.lru_cache(maxsize=1)
def app_version() -> str:
    '''返回程序版本号；读取失败回退初始版本（不影响运行）。'''
    if getattr(sys, 'frozen', False):
        v = _exe_version()
        return v if v and v != 'unknown' else APP_VERSION_FALLBACK
    try:
        # utf-8-sig：手编的 pyproject 可能带 BOM，tomllib 不接受。
        text = (Path(__file__).resolve().parent.parent / 'pyproject.toml').read_text('utf-8-sig')
        return str(tomllib.loads(text)['project']['version'])
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        return APP_VERSION_FALLBACK


def _exe_version() -> str:
    '''从当前 exe 的版本资源里读 FileVersion（打包模式专用）。'''
    try:
        import ctypes
        from ctypes import wintypes

        path = sys.executable
        ver = ctypes.windll.version
        # 不显式声明 argtypes 时，ctypes 会把 str 转成 c_int 而抛 TypeError。
        ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        ver.GetFileVersionInfoW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        ]
        ver.GetFileVersionInfoW.restype = wintypes.BOOL
        ver.VerQueryValueW.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT),
        ]
        ver.VerQueryValueW.restype = wintypes.BOOL

        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return 'unknown'
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return 'unknown'
        ptr = ctypes.c_void_p()
        length = wintypes.UINT()
        if not ver.VerQueryValueW(
            ctypes.cast(buf, ctypes.c_void_p), '\\',
            ctypes.byref(ptr), ctypes.byref(length),
        ):
            return 'unknown'

        class _FixedFileInfo(ctypes.Structure):
            _fields_ = [
                ('dwSignature', wintypes.DWORD),
                ('dwStrucVersion', wintypes.DWORD),
                ('dwFileVersionMS', wintypes.DWORD),
                ('dwFileVersionLS', wintypes.DWORD),
                ('dwProductVersionMS', wintypes.DWORD),
                ('dwProductVersionLS', wintypes.DWORD),
                ('dwFileFlagsMask', wintypes.DWORD),
                ('dwFileFlags', wintypes.DWORD),
                ('dwFileOS', wintypes.DWORD),
                ('dwFileType', wintypes.DWORD),
                ('dwFileSubtype', wintypes.DWORD),
                ('dwFileDateMS', wintypes.DWORD),
                ('dwFileDateLS', wintypes.DWORD),
            ]

        info = ctypes.cast(ptr, ctypes.POINTER(_FixedFileInfo)).contents
        ms, ls = info.dwFileVersionMS, info.dwFileVersionLS
        # 只取 major.minor.patch：build 段（ls & 0xFFFF）对日志无意义。
        # 例：python.exe 的 filevers 是 (3, 12, 13150, 0)，会显示成 3.12.13150。
        return f'{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}'
    except (AttributeError, OSError, ValueError, TypeError):
        return 'unknown'


# 日志轮转：单文件 5MB、保留 5 份。
# ★ 2026-12-09 从 2MB×3 提升：实测高频首屏 3 分钟就写满一份，
#   2MB×3 只能覆盖约 1 小时，排查时关键现场往往已被轮转掉。
LOG_MAX_BYTES = 5_000_000
LOG_BACKUP_COUNT = 5

# 这两个变量用来缓存路径计算结果。
# 原因：导入模块时会连续调用几次 data_dir()，每次都重新算路径 + 建目录
# 属于纯浪费，缓存起来只算一次。
# GitHub 相关域名后缀。
# ★ 这个判定不只 transport 用，Config 选 DoH 端点也要用（见 Config.endpoints_for）。
#   放在这里避免循环导入（transport 已 import config）。
GITHUB_SUFFIXES = ('github.com', 'githubusercontent.com', 'githubassets.com')


def is_github_host(host: str) -> bool:
    '''域名是否属于 GitHub 系列（含子域）。后缀匹配避免 notgithub.com 误判。'''
    h = host.lower().rstrip('.')
    return any(h == s or h.endswith('.' + s) for s in GITHUB_SUFFIXES)


# 这两个变量用来缓存路径计算结果。
# 原因：导入模块时会连续调用几次 data_dir()，每次都重新算路径 + 建目录
# 属于纯浪费，缓存起来只算一次。
_data_dir_cache: Path | None = None
_log_dir_cache: Path | None = None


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


def cleanup_stale_mei(max_age_hours: float = 24.0) -> None:
    '''清理自己遗留的 PyInstaller onefile 解压目录。

    【背景】
    onefile 每次运行都把 exe 解压到 %TEMP%\\_MEIxxxxxx\\（约 40 MB，随依赖版本浮动），
    正常退出会自动删除；被任务管理器强杀 / 崩溃 / 断电时清理钩子跑不完，
    目录就留下了。实测 7 个残留就占 250 MB 以上。

    【怎么保证不误删】六条全满足才动手，宁可漏删不误删：
      ① 只在打包运行（sys.frozen）时执行——源码运行没这种目录
      ② 跳过当前进程正在用的 sys._MEIPASS
      ③ 目录名以 _MEI 开头
      ④ 目录内同时有 utls 和 cryptography 子目录
         —— 这是本程序特有的依赖组合，别的 PyInstaller 程序不会同时用
      ⑤ 修改时间早于 max_age_hours 小时
         （24 小时：一个实例活过一整天的概率极低）
      ⑥ 删不掉（文件被占用）就跳过，不抛异常
    '''
    if not getattr(sys, 'frozen', False):
        return
    current = getattr(sys, '_MEIPASS', None)
    try:
        current_path = Path(current).resolve() if current else None
    except OSError:
        current_path = None

    temp = Path(os.environ.get('TEMP') or tempfile.gettempdir())
    cutoff = time.time() - max_age_hours * 3600
    removed = 0
    freed = 0
    try:
        candidates = list(temp.glob('_MEI*'))
    except OSError:
        return

    for d in candidates:
        try:
            if not d.is_dir():
                continue
            if current_path is not None and d.resolve() == current_path:
                continue  # 当前进程正在用
            # 特征校验：这两个目录同时出现，基本只可能是本程序
            if not (d / 'utls').is_dir() or not (d / 'cryptography').is_dir():
                continue
            if d.stat().st_mtime > cutoff:
                continue  # 太新，可能是别的实例刚启动
            size = sum(f.stat().st_size for f in d.rglob('*') if f.is_file())
            shutil.rmtree(d)
            removed += 1
            freed += size
        except OSError as e:
            # 被占用（可能另一个实例还在跑）→ 跳过，下次再试
            log.debug('[config] 清理遗留目录 %s 失败（可能被占用）：%s', d.name, e)

    if removed:
        # INFO：释放了磁盘空间，是用户该知道的事
        log.info(
            '已清理 %d 个遗留的临时解压目录，释放 %.1f MB',
            removed, freed / 1024 / 1024,
        )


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


class _FlushCloseFileHandler(logging.FileHandler):
    '''写一条就关文件的 handler。

    ★ 为什么需要它：父进程（tail 模式）只写 2~3 条决策日志，但如果像
      普通 FileHandler 那样一直持有句柄，子进程到轮转阈值时 rename
      会被占用而失败，logging 随后**静默丢弃所有写入**（实测日志卡死）。
      每写完就关、下次写再开，句柄几乎一直是空闲的。
    ★ 为什么不用 handler.close()：它会把 handler 标记成 _closed，
      之后 handle() 直接不再调 emit，等于永久停写。这里只关 stream。
    ★ append 模式下多个进程少量写是安全的（每行一次 write）。
    '''

    def emit(self, record: logging.LogRecord) -> None:
        # 父类 emit 在 stream 为 None 时会自动重新打开文件
        super().emit(record)
        self.acquire()
        try:
            if self.stream is not None:
                self.stream.flush()
                self.stream.close()
                self.stream = None
        except Exception:  # noqa: BLE001  关不掉也不应该影响主流程
            pass
        finally:
            self.release()


class _SafeRotatingFileHandler(logging.handlers.RotatingFileHandler):
    '''轮转失败时继续写原文件，而不是静默停写。

    ★ RotatingFileHandler.doRollover() 在 Windows 上很容易失败：
      只要 accelerator.log 还被**任何**其他句柄打开（杀毒软件扫描、
      编辑器、PowerShell 的 Get-Content、上一个进程的残留句柄），
      os.rename() 就会抛 PermissionError。
      而 logging 的默认错误处理会把这次及**之后所有**写入静默丢弃
      —— 表现就是“日志毫无征兆地停掉”（本文件踩过）。
    ★ 这里降级为「轮转失败也继续写原文件」：文件会超过上限（LOG_MAX_BYTES），
      但日志不会丢。对排查工具来说，不丢比文件小重要。
    ★ 失败后 SKIP_ROLLOVER_SECONDS 内不再重试，否则每条日志都会
      去 rename 一次并抛一次异常。
    '''

    # 失败后这么久内不再重试轮转。60 秒：归档够及时，又不至于每条日志
    # 都去 rename 一次并抛一次异常。（文件在这 60 秒里会继续变大，日志不丢）
    SKIP_ROLLOVER_SECONDS = 60.0

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._skip_rollover_until = 0.0

    def shouldRollover(self, record: logging.LogRecord) -> bool:
        # 刚失败过：暂时放弃轮转（文件会变大，但不会刷屏也不会丢日志）
        if time.time() < self._skip_rollover_until:
            return False
        # ★ 父类返回的是 0/1（int），这里统一成 bool
        return bool(super().shouldRollover(record))

    def doRollover(self) -> None:
        try:
            super().doRollover()
        except OSError as e:
            self._skip_rollover_until = time.time() + self.SKIP_ROLLOVER_SECONDS
            # 父类失败前已经关掉了 stream，这里必须重新打开，否则写入会全丢
            if self.stream is None:
                try:
                    self.stream = self._open()
                except OSError:
                    return
            log.debug(
                '[config] 日志轮转失败（%s: %s），%d 秒内不再尝试，继续写入原文件',
                type(e).__name__, e, self.SKIP_ROLLOVER_SECONDS,
            )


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
    file_logging: bool = True,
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

    log.debug(
        '[config] 开始配置日志（控制台输出=%s 详细格式=%s 调试模式=%s）',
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
        except Exception:  # noqa: BLE001  旧 handler 关不掉也不影响新配置，忽略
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
    # ★ file_logging=False 用于「父进程 tail 子进程日志」的场景：
    #   两个进程都持有 accelerator.log 的句柄，Windows 下轮转时 rename
    #   会因被另一个句柄占用而失败，logging 随后**静默丢弃所有后续写入**
    #   （实测现象：日志卡在 2MB 不再增长、.1/.2 消失）。
    #   所以父进程改用「写完就关」的 handler，句柄只在写的那一瞬间存在。
    _log_path = log_dir() / 'accelerator.log'
    try:
        fh: logging.Handler
        if file_logging:
            fh = _SafeRotatingFileHandler(
                _log_path,
                maxBytes=LOG_MAX_BYTES,      # 单文件 5MB
                backupCount=LOG_BACKUP_COUNT,  # 最多留 5 个历史文件（.1 ~ .5）
                encoding='utf-8',
            )
        else:
            # ★ 写同一个文件，但每写完立即释放句柄。
            #   这样日志不分裂，且轮转时不会因为“另一个进程还拿着文件”
            #   而 rename 失败（Windows 下那就是静默停写）。
            fh = _FlushCloseFileHandler(_log_path, encoding='utf-8')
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
            '[config] 文件日志已就绪（路径=%s 级别=DEBUG 单文件%.1fMB 保留%d份）',
            _log_path, LOG_MAX_BYTES / 1024 / 1024, LOG_BACKUP_COUNT,
        )
        # ★ 控制台 handler 的级别只能到这里才能记:之前打的话，
        #   文件 handler 还没装，而控制台 handler 自己是 INFO，DEBUG 会被过滤，
        #   结果这条日志两头都落不下。
        log.debug('[config] 控制台日志 %s', console_desc)
    except OSError as e:
        # 日志写不了（目录只读、磁盘满）不应该让整个程序起不来
        log.debug('[config] 无法创建日志文件（%s: %s），本次只有控制台输出',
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
    log.debug('[milestone] %d/%d %s: %s', step, total, stage, detail)


def log_snapshot(cfg: Config) -> None:
    '''把关键参数压成一行 DEBUG，便于回看「当时用的是哪套值」。

    ★ 配置全内置在代码里、不落盘：没有这条快照，旧日志就无法说明
      当时的 TTL / 超时 / 探测数 / 端点，排查时只能靠猜版本。
    '''
    log.debug(
        '[config] 快照 listen=%s:%s domains=%d doh=%s ech_ttl=%ss neg_ttl=%ss '
        'idle_reset=%ss doh_timeout=%ss tcp=%ss tls=%ss probe=%dx%s max_cand=%d '
        'rank=%ss read=%ss verify=%s log=%dx%d',
        cfg.listen_host, cfg.listen_port, len(cfg.proxy_domains),
        ','.join(cfg.doh_endpoints), cfg.ech_cache_ttl, cfg.ech_negative_ttl,
        cfg.idle_reset_seconds, doh.TIMEOUT, cfg.tcp_connect_timeout,
        cfg.connect_timeout, cfg.probe_top_n, cfg.probe_timeout,
        cfg.max_candidates, cfg.rank_timeout, cfg.read_timeout,
        cfg.verify_upstream, LOG_MAX_BYTES, LOG_BACKUP_COUNT,
    )


# ★ 不再有配置文件：所有参数内置在 Config 的默认值里。
#   用户要求「除了日志文件和证书文件，不允许额外生成文件在本地」，
#   所以 config.json / ech-cache.json 都已改成纯内存实现。
#   改配置只能改这里的默认值后重新打包。


@dataclass
class Config:
    '''所有可调参数。

    用 dataclass 是为了自动获得"构造函数 + 默认值 + 转字典"，
    省掉手写一堆 __init__。
    '''

    # ── DNS 相关 ────────────────────────────────────────────────
    # 多个 DoH 服务器。★ 分两组，见下面的 doh_endpoints / github_doh_endpoints。
    #   权威端点给所有域名用；GitHub 专用端点只给 GitHub 域名用。
    doh_endpoints: list[str] = field(
        default_factory=lambda: ['https://aaa.ddd.oaifree.com/query-dns']
    )
    # GitHub 专用端点：**只对 GitHub 域名启用**（见 endpoints_for）。
    # ★ 为什么要隔离：实测 doh.pub / alidns 对 linux.do 返回 Facebook IP
    #   （157.240.3.50 / 31.13.85.169），用于 ECH 域名会让 TLS 握手直接 RST。
    #   但它们对 GitHub 有价值——GitHub 的 DNS 污染只是“给另一条真实线路”，
    #   而且这两个端点常给出更快的 Azure IP（实测 45~70ms）。
    github_doh_endpoints: list[str] = field(
        default_factory=lambda: [
            'https://doh.pub/dns-query',
            'https://dns.alidns.com/dns-query',
        ]
    )
    # 备用域名：当目标域名的 ECH 配置拿不到时，改问这个域名。
    # 前提是它和目标域名共用同一把 Cloudflare 公钥（见模块顶部的解释）。
    ech_fallback_domain: str = 'jsdelivr.com'

    # ── 镜像重写 ──────────────────────────────────────────
    # raw 托管在 Fastly（185.199.108.0/22），没有 ECH。早先这里的注释写的是
    # 「SNI 被真封、所有 IP 都 RST」，但实测已不成立：明文 SNI 能握手、
    # 也能拿到 200。真正的问题是质量——4 个 IP 里通常只有 1~2 个可达，
    # 且吞吐只有约 90KB/s（镜像约 443KB/s）。
    #
    # ★ 默认 False = 镜像优先、直连兜底：
    #   镜像吞吐约 443KB/s（实测），直连只有 ~90KB/s，而且 raw 的 4 个
    #   Fastly IP 里通常只有 1~2 个可达。所以公开文件走镜像快路径，
    #   镜像全挂时才付直连的代价。
    # ★ True = 直连优先、镜像兜底。适合「更信任直连」或镜像经常挂的场景。
    # ★ 带 ?token= 的私有仓库链接不受这个开关影响：它**只能**走直连
    #   （镜像访问不到私有仓库，而且会把短期凭据发给第三方）。
    raw_direct_first: bool = False
    # 单次直连的超时（秒）。直连常遇到半死的 Fastly IP，用 read_timeout
    # （60s）会让用户干等到超时才回落镜像；到点就换路。
    raw_direct_timeout: float = 15.0

    # 直连失败后的镜像兜底。按顺序尝试，前面的不行就用后面的。
    #   raw:  /用户/仓库/分支/路径
    #   jsD:  /gh/用户/仓库@分支/路径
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
    # ③ raw.githubusercontent.com：既无 ECH；实测**明文 SNI 能握手、也能拿 200**，
    #    真正的问题是吞吐（直连约 90KB/s，镜像约 443KB/s），所以默认镜像优先、
    #    直连兜底（见 proxy._rewrite_mirror；开关是 raw_direct_first）。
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
    # ★ 否定缓存（确认「该域名没有 ECH」）多久过期（秒）。
    #   60s 是 2026-12-06 从 600s 改的：实测私有 DoH 端点会间歇性超时，
    #   而旧实现把超时也当成「无 ECH」写进 10 分钟缓存，锁屏后撞上一次
    #   就会让 linux.do 连续十分钟明文 SNI 被 RST。60s 让它能在
    #   端点恢复后一分钟内自愈，同时仍能挡住 GitHub 的重复查询。
    ech_negative_ttl: float = 60.0
    # 无访问超过该时长就认为「刚从锁屏/休眠回来」，重建上游会话与 ECH 缓存（秒）。
    # 30 分钟：锁屏一下午是常见场景；而浏览中途停几分钟不该触发
    # （否则每次回来都要重新握手，反而变慢）。
    idle_reset_seconds: float = 1800.0
    # 建立 TCP + TLS 握手的超时（秒）
    # ★ 从 10 降到 3：实测候选 IP 里将近一半根本不通，而连接超时
    #   是串行等特——一个坏 IP 等 10 秒，用户就是“页面卡住”。
    #   现在解析阶段已经按延迟排过序，3 秒足够让正常 IP 建连
    #   （实测最快 60ms、最慢可用 IP 约 1.3s）。
    #
    # ★ 已拆分：本值现在只管 **TLS 握手**阶段（见 tcp_connect_timeout）。
    connect_timeout: float = 3.0
    # TCP 三次握手的超时（秒）。★ 单独设得比 TLS 短：
    #   实测失败候选里绝大多数是“TCP 就建不起来”（日志里整段卡满 3s），
    #   而 TCP 一旦能连，实测中位 215ms、P99 1.3s，1.5 秒完全够。
    #   而 TLS 阶段有 3.3% 成功握手需 >1.5s（最大 6.6s，多为 linux.do），
    #   所以 TLS 仍用含余量的 connect_timeout。两者拆开后，
    #   坏 IP 快速滚开、慢但可用的 IP 不被误杀。
    tcp_connect_timeout: float = 1.5

    # ── h2 预检 ──────────────────────────────────────────────────
    # 新建 h2 会话后先发一个 HEAD / 确认这个 IP 真的在服务该域名。
    # 实测存在「TCP/TLS 都通但 HTTP 不响应」的半死 IP（如 140.82.113.4：
    # TLS 469ms 成功，h2 请求 4 秒超时），open_tls 只验证到 TLS 层挑不出来，
    # 一旦选中就会卡到 read_timeout（60 秒），用户看到的是页面一直转。
    # ★ probe_timeout = 2.0s 的依据（与「试几个」是两件事）：
    #   实测健康的 h2 预检只要 199~214ms，2 秒有 10 倍余量。
    #   ★ 它只决定「单个候选等多久」，决定「试几个」的是 probe_top_n；
    #     探测是**并发**的，所以最坏耗时不是 N×timeout，而是
    #     hard_cap（= probe_timeout + 2.0，见 transport._race_candidates）。
    #   ★ 第 2 轮（兜底）会把单个候选的超时提至 4.0s：实测部分可用 IP
    #     （如 140.82.112.3）的响应要 1.96~2.27s，正好卡在 2.0s 边界上。
    probe_timeout: float = 2.0   # 单个候选的预检超时（秒）

    # ★ 选 IP 的策略：先按 TCP 延迟排序，取前 N 个，再并发测**真实吞吐**，取第一。
    #
    # 为什么不能只按 TCP 延迟：实测同一时刻不同 IP 的下载吞吐能相差 5.6 倍
    #   （255KB/s ~ 1430KB/s），而 TCP 延迟却差不多。只按延迟选会挑中
    #   「TCP 快但下载慢」的节点，github.com 首页 537KB 就能从 0.7s 拖到 2.5s。
    # 为什么要先取前 N 而不是全部：全部直接测吞吐太贵（几十个候选 × TLS 握手）；
    #   而 TCP 延迟本身是个靠谱的粗筛，慢到连不上的已经被排到最后。
    # ★ 10 → 5 → 10 → 15：5 当时是为了压冷启动耗时（每个候选一次 TLS 握手
    #   + 64KB 探测），但它成立的前提是「TCP 延迟排序后前 5 个已覆盖可用节点」。
    #   实测这个前提不成立：GFW 会劫持一批 IP——TCP 握手能过、TLS
    #   ClientHello 被丢，它们的延迟反而更低，把前 5 名额占满，
    #   导致第 1 轮几乎必然全灭，被迫多走一轮（实测多花 3~4s）。
    # ★ 为什么再提到 15：第 1 轮只测 10 个 = 只覆盖 32% 的候选，
    #   而「唯一能用的 IP」因为 TCP 延迟偏高常排到第 11~31 位（实测
    #   140.82.112.3 就排在第 9，差一点就被挤出第 1 轮）。
    #   15 把第 1 轮覆盖率提到 48%，同时因为并发上限是 32，
    #   15 个候选仍是一批发出，耗时不变；反过来第 2 轮剩的候选
    #   更少（21 → 16），总耗时不升反降。
    # 对所有域名生效（linux.do / idcflare / GitHub 一致）。
    probe_top_n: int = 15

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
    # ★ 本值现在只是「**主流程愿意等它多久**」，不是抓取预算：
    #   实测 GET /meta 要 3.6s（body 里 91 个 web 段 + 26 个 api 段 +
    #   111 个 git 段），1.5s 必然超时。真正的抓取预算在 transport 的
    #   _META_FETCH_BUDGET（6s），主流程 1.8s 后跳过、线程在后台跑完
    #   并写进缓存（TTL 24h），下一次解析直接命中。
    github_meta_timeout: float = 1.5
    # ★ 从 16 提到 32：GitHub 域名实测有 31 个候选（三方合并后），
    #   而「唯一能完成 TLS 的 IP」按 TCP 延迟排在第 28 位——
    #   因为 TCP 通不代表 TLS 通：GFW 会劫持那些 IP（TCP 握手能过、
    #   ClientHello 被丢），它们的 TCP 延迟反而更低，把前 16 个名额占满，
    #   真正的可用 IP 被截掉，第 2 轮也够不到。
    #   32 能让排序后的全部候选都进入两轮探测。
    #   linux.do / idcflare 只有 2~5 个候选，不受影响。
    max_candidates: int = 32       # 单个域名的候选 IP 总数上限（控制测速耗时）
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

    def endpoints_for(self, host: str) -> list[str]:
        '''按域名选 DoH 端点列表。

        GitHub 域名 → 权威 + GitHub 专用（多撒网，候选更多）
        其他域名   → **只用权威端点**（doh.pub / alidns 对 linux.do 等
                     会返回 Facebook 段污染 IP，握手直接 RST）

        ★ 不再按 Copilot / 网页细分组：
          不同段的 IP 拿到错误的 Host 上，会在握手（证书不匹配）或
          h2 预检（400/5xx）阶段被筛掉。因此让候选池尽量大、
          由检查机制决定——比硬编码“哪类域名用哪个段”更耐得住 IP 变动。
        '''
        if is_github_host(host):
            return self.doh_endpoints + self.github_doh_endpoints
        return self.doh_endpoints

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


def load_config() -> Config:
    '''返回内置配置（纯内存，不读写任何文件）。

    ★ 为什么不落盘：
      用户要求「除了日志文件和证书文件，不允许额外生成文件在本地」。
      所以配置全部内置在 Config 的默认值里，按实测最优设置：
        - doh_endpoints：3 个端点（不同类型 IP 合并后候选更全）
        - connect_timeout：3 秒（TLS 握手超时）
    - tcp_connect_timeout：1.5 秒（TCP 建连超时，坏 IP 快速滚开）
        - proxy_domains：49 个（linux.do / idcflare / GitHub 全站）

      代价：用户无法自己调参数。要改就改 Config 的默认值并重新打包。
    '''
    return Config()


# 每个域名一把「取 ECH 配置」的锁：同域名的并发首访问只查一次 DoH。
# ★ 与 transport 的 IP 解析单飞同款：一个页面开 6 条 h2 流打同一个新域名时，
#   不加锁会各自去问一次 DoH（每次最坏 6 秒），而且会一起撞在 DoH 那把
#   串行锁上排队。
_ech_locks: dict[str, threading.Lock] = {}
_ech_locks_guard = threading.Lock()


def _ech_lock(host: str) -> threading.Lock:
    with _ech_locks_guard:
        return _ech_locks.setdefault(host, threading.Lock())


# 命中类日志限频：{host: 上次打印时间}，同一域名 60s 内只记一条。
# ★ 每条请求都会命中缓存，全打出来实测占日志 12%（原先 2MB 只能存 20 分钟）；
#   排查时看首条即可，异常 / 失败类日志不限频。
_ech_hit_logged: dict[str, float] = {}


def _log_ech_hit(host: str) -> None:
    now = time.time()
    if now - _ech_hit_logged.get(host, 0.0) < 60:
        return
    _ech_hit_logged[host] = now
    log.debug('[ech] 缓存命中 %s', host)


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

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        # ★ 缓存只在内存，不再落盘：进程退出即失效。
        #   理由同上（不生成额外文件）。代价是每次启动要重新查一次 ECH，
        #   但常驻代理只在启动时付一次（约 0.2~0.7 秒/域名），可接受。
        #   内存里的结构：{域名: {ech: bytes, expires: 时间戳, ...}}
        self._cache: dict[str, dict] = {}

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
            log.debug('[ech] 缓存 %s 已过期', host)
            return None
        if item.get('negative'):
            log.debug('[ech] 否定缓存命中 %s（确认无 ECH）', host)
            return b''
        # 缓存里直接就是 bytes（不再经过 base64：那层只是为了沿用旧磁盘
        # 格式，留着等于每个请求命中时都白解码一次）。
        raw = item.get('ech')
        if isinstance(raw, bytes):
            _log_ech_hit(host)
            return raw
        # 缓存内容坏了 → 当作没有，重新去查
        return None

    def _store_negative(self, host: str) -> None:
        '''缓存「该域名确实没有 ECH」这个否定结果。

        ★ 为什么必须缓存否定结果：
          GitHub 系域名都没有 ECH，如果不缓存，每个请求都要花 ~600ms
          去问一次 DoH 才能确认“还是没有”，一个页面几十个资源就是几十秒，
          而且会把私有 DoH 打到限流。

        ★ TTL 取 `ech_negative_ttl`（60s）而不是 10 分钟：
          这个缓存**只在「查询成功但确实没有 ECH」时**写入。
          DoH 超时/出错不会走到这里（见 `_fetch` 的异常分支）。
          取短是为了让端点短暂故障后能在一分钟内自愈。
        '''
        self._cache[host] = {
            'negative': True,
            'expires': time.time() + self.cfg.ech_negative_ttl,
            # float → int 截断存成整数秒；不会抛 ValueError（只有 int('abc') 才会）
            'fetched_at': int(time.time()),
        }

    def _store(self, host: str, raw: bytes) -> None:
        '''把 ECH 配置写入内存缓存。

        直接存 bytes。缓存已经不落盘，之前那层 base64 只是为了沿用旧的
        磁盘格式；留着它等于让每个请求命中时都白解码一次。
        '''
        self._cache[host] = {
            'ech': raw,
            'expires': time.time() + self.cfg.ech_cache_ttl,
            'fetched_at': int(time.time()),  # 记录抓取时间，便于人工排查（float→int 不会抛错）
        }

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
                return self._hit_result(host, hit)
            # ★ 单飞：同域名的并发首访问只让一个线程去查 DoH，其余等它的
            #   结果（等锁后先重查缓存）。不加锁时一个页面开 6 条 h2 流会
            #   各自去问一次，而且会一起撞在 DoH 那把串行锁上排队。
            with _ech_lock(host):
                hit = self._cached(host)
                if hit is not None:
                    return self._hit_result(host, hit)
                return self._fetch(host)

        # 强制刷新：调用方明确要最新值，不占单飞锁
        return self._fetch(host)

    @staticmethod
    def _hit_result(host: str, hit: bytes) -> tuple[bytes | None, str]:
        '''把缓存命中值翻译成 (配置, 来源说明)。'''
        if not hit:
            # b'' = 缓存了「确认无 ECH」的否定结果
            return None, f'{host}(缓存:无 ECH)'
        return hit, f'{host}(缓存)'

    def _fetch(self, host: str) -> tuple[bytes | None, str]:
        '''真正去问 DoH：第 ②~④ 级回退链。'''
        # ── 第 ② 级：直接问目标域名 ────────────────────────────
        # 注意 try/except/else 这个组合：
        #   try 正常走完（没抛异常）→ 执行 else
        #   抛异常 → 执行 except
        # 没有这两种中的任何一种情况是"不可能"的，所以 detail 一定被赋值。
        queried_ok = False
        # ★ 端点级失败（超时 / HTTP 错误）不跑第③级：备用域名问的是**同一个端点**，
        #   必然一起失败，白等一倍超时（4s×2）。只有报文解析类失败（ValueError）
        #   才值得再试，因为那可能是域名本身的记录异常、备用域名仍有机会。
        endpoint_failed = False
        try:
            log.debug('[ech] 查询 %s 的 HTTPS RR', host)
            rec = doh.https_record(host, self.cfg.endpoints_for(host))
            queried_ok = True
            if rec and rec.ech:
                self._store(host, rec.ech)
                log.debug('[ech] 取得 %s 的 ECH 配置（%dB）', host, len(rec.ech))
                return rec.ech, host
            # ★ 查询成功但确实没有 ECH → 缓存这个否定结果。
            # 不缓存的话，GitHub 每个请求都要重查 DoH（~600ms/次）。
            self._store_negative(host)
            detail = '目标域名没有 HTTPS 记录' if rec is None else '目标域名声明不使用 ECH'
        except (RuntimeError, OSError, ValueError) as e:
            endpoint_failed = not isinstance(e, ValueError)
            # 只取最后一行的原因，并把换行压成空格 ——
            # 否则一条异常会在日志里散成好几行，破坏“一行一条”的结构。
            detail = str(e).splitlines()[-1] if str(e) else type(e).__name__
            log.debug('[ech] 查询 %s 的 HTTPS RR 失败: %s', host, ' '.join(str(e).split())[:200])

        # ── 第 ③ 级：问备用域名（共用 CF 公钥）────────────────
        fb = self.cfg.ech_fallback_domain
        if not queried_ok and fb and fb != host and not endpoint_failed:
            log.debug('[ech] 尝试共享密钥回退: %s', fb)
            try:
                # fb 是回退域名（jsdelivr.com），但端点要按**原 host** 选：
                # GitHub 能用国内 DoH，linux.do 只能问权威端点。
                rec = doh.https_record(fb, self.cfg.endpoints_for(host))
                if rec and rec.ech:
                    # 注意：这里把这个配置存成 host 的缓存。
                    # 前提是两者共用同一把密钥——本模块开头已验证过。
                    self._store(host, rec.ech)
                    return rec.ech, f'{fb}(共享密钥回退)'
            except (RuntimeError, OSError, ValueError) as e:
                detail += f'; 回退也失败: {type(e).__name__}'
                log.debug('[ech] 回退域名 %s 也失败: %s', fb, e)

        # ── 第 ④ 级：过期缓存兜底 ──────────────────────────────
        # 前面全失败了。手头如果有旧配置，宁可用旧的也别让程序彻底没法工作。
        # 风险：如果 CF 已经轮换密钥，旧配置可能被拒（握手失败），
        #       但那只影响"这次连不上"，不会造成更坏的后果。
        stale = self._cache.get(host)
        if isinstance(stale, dict):
            raw = stale.get('ech')
            if isinstance(raw, bytes):
                return raw, f'{host}(过期缓存兜底)'

        return None, detail

    def clear(self) -> None:
        '''清空内存缓存。

        锁屏/休眠唤醒后由 proxy 调用：旧配置可能刚好过期，而唤醒后的网络
        又不稳；与其让第一个请求去撞「过期 + 超时」，不如先清掉、
        让下一次 `get()` 重新走完整的回退链。
        '''
        self._cache.clear()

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
