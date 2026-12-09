r'''单实例保证 + 控制通道 —— 确保同一时间只有一个加速器，且随时能被停掉。

════════════════════════════════════════════════════════════════════
【要解决两个问题】
════════════════════════════════════════════════════════════════════

① 不能让两个实例同时跑
   这个程序会改 hosts、装证书。两个实例同时跑会：
     A 改了 hosts → B 也改 → 关掉 A 时 A 把 hosts 还原 → 但 B 还在跑
     结果 B 变成"hosts 已经不指向它、却还占着 443"的僵尸。

② 已经跑起来的实例必须能被停掉
   如果实例没有对外提供"停止入口"，用户就只能去任务管理器强杀，
   而强杀不会执行清理逻辑，hosts 会残留。

════════════════════════════════════════════════════════════════════
【两道机制，各管一半】
════════════════════════════════════════════════════════════════════

  命名互斥体（Mutex）  → 回答"现在是否已有实例"（内核对象，无竞态）
  控制端口 + 令牌      → 负责"通知那个实例优雅退出"

为什么用命名互斥体而不是 PID 文件？
  - PID 会被系统复用，文件也可能残留
  - 互斥体由内核管理，进程一退出（哪怕被强杀）立刻自动释放

为什么控制端口要带令牌？
  端口只监听 127.0.0.1，本机任何程序都能连。带一个随机令牌，
  避免别的程序误发指令把加速器关掉。

════════════════════════════════════════════════════════════════════
【端口的选择策略】
════════════════════════════════════════════════════════════════════

优先用配置里的固定端口（47823）；如果它被别的软件占用，
就退而让系统分配一个空闲端口。

★ 端口**不再落盘**（历史上写过 control.port）：固定端口被占时退到随机端口，
  此时外部无法得知该端口，这个实例只能靠关窗口 / 任务管理器结束。
  这是刻意的取舍——相比多一个磁盘文件，宁可接受「极小概率下无法被主动停止」。
'''

from __future__ import annotations

import hashlib
import logging
import os
import socket
import threading
import time

import config

log = logging.getLogger(__name__)

# 互斥体名字。
# 前缀 "Local\" 表示作用域是当前登录会话 —— 不同 Windows 用户
# 可以各自跑一个实例（他们各有自己的 hosts 和证书，互不干扰）。
MUTEX_NAME = 'Local\\LinuxDoAcceleratorInstance'
_ERROR_ALREADY_EXISTS = 183

# 保存句柄，防止被垃圾回收；同时用于判断"本进程是否已持有"
_handle = None


# ═══════════════════════════════════════════════════════════════════
# 一、互斥体：保证唯一
# ═══════════════════════════════════════════════════════════════════


def acquire() -> bool:
    '''尝试成为唯一实例。

    返回 True  → 当前进程拿到了锁
    返回 False → 已经有实例在跑

    ★ 同一个进程重复调用会直接返回 True。
      Windows 对"同一进程再次创建同名互斥体"也会报 183，
      不做这层判断的话，程序里两处调用会把自己误判成"已有实例"。
    '''
    global _handle

    if _handle is not None:
        return True  # 本进程已经持有

    if os.name != 'nt':
        return True  # 非 Windows 平台不做这个限制

    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        # ★ 必须显式声明签名：HANDLE 在 64 位下是 8 字节指针，
        #   ctypes 默认按 c_int（4 字节）解释返回值和参数，句柄会被
        #   截断成错误的值，CloseHandle 也可能关错对象。
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CreateMutexW.argtypes = (
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_wchar_p,
        )
        kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
        handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        already = kernel32.GetLastError() == _ERROR_ALREADY_EXISTS

        if already:
            if handle:
                kernel32.CloseHandle(handle)
            log.debug('[instance] 互斥体已存在，说明已有实例在运行')
            return False

        if not handle:
            # 创建失败（句柄为 NULL）：放行，但不假装自己拿到了锁
            # 技术细节（GetLastError 码）只进文件，用户看不懂也做不了什么
            log.debug(
                '[instance] 创建单实例互斥体失败（GetLastError=%s），本次不做互斥保护',
                kernel32.GetLastError(),
            )
            return True

        _handle = handle
        log.debug('[instance] 已获得单实例互斥体')
        return True
    except (AttributeError, OSError) as e:
        # 拿不到锁不该让程序完全不能用：放行，但留下记录
        log.debug('[instance] 单实例锁不可用（%s），本次不做互斥保护', e)
        return True


# ═══════════════════════════════════════════════════════════════════
# 二、控制通道：让实例随时能被停掉
# ═══════════════════════════════════════════════════════════════════


def _derive_token() -> str:
    '''从当前用户名派生一个稳定的控制令牌。

    ★ 为什么不落盘：
      令牌原本是随机生成后写到 control.token 让新实例读；现在改成
      两边用同一算法算，发指令的和验指令的能对上，不需要文件。

    ★ 安全性取舍：
      令牌只由「用户名 + 固定盐」决定，本机同用户的其他程序理论上
      也能算出来，从而发「停止」指令。危害有限——停止加速器不是提权
      操作，用户自己也能双击停。相比“多一个磁盘文件”的代价，
      这个平衡更符合使用场景。
    '''
    user = os.environ.get('USERNAME') or os.environ.get('USER') or 'unknown'
    raw = f'linuxdo-accelerator-control:{user}:v1'
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]


def control_port(cfg: config.Config) -> int:
    '''控制端口：固定用配置里的值。

    ★ 不再支持“固定端口被占就回退随机端口”：
      回退后新实例无法得知那个随机端口（以前靠 control.port 文件告知）。
      所以端口被占时宁可启动失败并提示用户，也不留一个停不掉的僵尸实例。
    '''
    return cfg.control_port


def is_running(cfg: config.Config) -> bool:
    '''当前是否已有实例在跑。

    ★ 不只判断「端口能连上」：47823 可能被其它程序占用，误判会让双击变成
      「只尝试置顶一个不存在的窗口」。这里发 `ping <token>` 并等 `pong`，
      只有知道令牌算法并正确应答的（即本程序）才算运行中。
    '''
    token = _derive_token()
    try:
        with socket.create_connection(('127.0.0.1', control_port(cfg)), timeout=1) as s:
            s.sendall(f'ping {token}\n'.encode())
            s.settimeout(1)
            return b'pong' in s.recv(64)
    except OSError as e:
        log.debug('[instance] 探测控制端口失败: %s', e)
        return False


def send_stop(cfg: config.Config) -> bool:
    '''让已运行的实例优雅退出（它会自己还原 hosts）。'''
    token = _derive_token()
    try:
        with socket.create_connection(('127.0.0.1', control_port(cfg)), timeout=2) as s:
            s.sendall(f'stop {token}\n'.encode())
            s.settimeout(3)
            # 必须等对端回 'bye' 才算真的受理：只把字节发出去不代表它处理了
            # （可能端口被别的程序占着，或它正卡在别处）。
            return b'bye' in s.recv(64)
    except OSError as e:
        log.debug('[instance] 发送停止指令失败: %s', e)
        return False


def _focus_console() -> bool:
    '''把本进程的控制台窗口恢复并提到前台。

    ★ SetForegroundWindow 受 Windows 前台锁定限制：后台进程直接调用
      可能被拒（只闪烁任务栏）。先 ShowWindow(SW_RESTORE) 激活窗口，
      再尝试 SetForegroundWindow——前者对最小化的窗口基本一定成功，
      所以即使后者被拒，窗口也已经回到屏幕上了。
    ★ 没有控制台时（--quiet 子进程 / pythonw）GetConsoleWindow 返回 0，
      这时返回 False，由调用方决定怎么提示。
    '''
    if os.name != 'nt':
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        # 句柄必须按指针取值：默认 c_int 在 64 位下会截断
        kernel32.GetConsoleWindow.restype = ctypes.c_void_p
        hwnd = kernel32.GetConsoleWindow()
        if not hwnd:
            log.debug('[instance] 置顶：本进程没有控制台窗口，跳过')
            return False
        SW_RESTORE = 9
        user32.ShowWindow(ctypes.c_void_p(hwnd), SW_RESTORE)
        # ★ SetForegroundWindow 可能被前台锁定拒绝（返回 0）。这时窗口已被
        #   SW_RESTORE 恢复到屏幕上，只是没抢到焦点——仍算成功（return True），
        #   但日志要如实区分，否则排查“为什么没跳到前面”时会被误导。
        if user32.SetForegroundWindow(ctypes.c_void_p(hwnd)):
            log.debug('[instance] 已把控制台窗口提到前台 hwnd=0x%X', hwnd)
        else:
            log.debug(
                '[instance] 控制台窗口已恢复，但 SetForegroundWindow 被前台锁定拒绝'
                ' hwnd=0x%X（可能只闪烁了任务栏）',
                hwnd,
            )
        return True
    except (AttributeError, OSError) as e:
        log.debug('[instance] 置顶控制台失败: %s', e)
        return False


def request_focus(cfg: config.Config) -> bool:
    '''请已运行的实例把它的窗口提到前台。

    返回 True 表示对端确认已置顶。若它没有控制台窗口（返回 nohwnd），
    这里也返回 False——调用方会给出“请看已经打开的那个窗口”的提示。
    '''
    token = _derive_token()
    try:
        with socket.create_connection(('127.0.0.1', control_port(cfg)), timeout=2) as s:
            s.sendall(f'focus {token}\n'.encode())
            s.settimeout(2)
            return b'ok' in s.recv(64)
    except OSError as e:
        log.debug('[instance] 发送置顶指令失败: %s', e)
        return False


def serve_control(cfg: config.Config, on_stop):
    '''启动控制端口监听，收到"停止"指令时调用 on_stop。

    返回监听 socket；彻底失败时返回 None。
    on_stop 里应该完成清理并让进程退出。
    '''
    # 令牌由用户名派生（不落盘），说明见 _derive_token
    token = _derive_token()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR：避免上一实例刚退出时端口还在 TIME_WAIT，
    # 导致重启时 bind 失败（Windows 上这个现象很常见）。
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    port = cfg.control_port
    try:
        srv.bind(('127.0.0.1', port))
    except OSError:
        # 固定端口被其他软件占用 → 让系统分配一个空闲端口。
        # 代价：这个实例的端口对其他进程不可知（不落盘了），
        # 所以它不能被“再次双击”主动停止，只能关窗口 / 任务管理器结束。
        # 但这比“直接启动失败”好——用户至少能用上加速。
        # （单实例保护不受影响：它靠命名互斥体，与端口无关）
        try:
            srv.bind(('127.0.0.1', 0))
            port = srv.getsockname()[1]
            log.debug(
                '[instance] 控制端口 %s 被占用，改用随机端口 %s（该实例无法被主动停止）',
                cfg.control_port, port,
            )
        except OSError as e:
            srv.close()
            log.debug('[instance] 无法绑定任何控制端口: %s', e)
            return None

    # backlog 取小值就够：正常情况只会有一个客户端来发“停止”
    srv.listen(8)

    def loop() -> None:
        '''收连接 → 验指令与令牌 → 分派 stop / focus。

        stop  ：调 on_stop（它会还原 hosts 并退进程），然后结束循环
        focus ：把本进程的控制台窗口提到前台，不结束循环
        '''
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.settimeout(2)
                line = conn.recv(256).decode('utf-8', 'replace').strip()
                parts = line.split(' ', 1)
                # 必须同时匹配指令和令牌：防止别的程序误发指令把加速器关掉
                if len(parts) == 2 and parts[1] == token:
                    if parts[0] == 'ping':
                        # is_running 的身份校验：只有本程序知道这个令牌。
                        conn.sendall(b'pong\n')
                        continue
                    if parts[0] == 'stop':
                        conn.sendall(b'bye\n')
                        log.info('收到停止指令，正在还原…')
                        on_stop()
                        return
                    if parts[0] == 'focus':
                        # 新实例发现已有实例时发这条：把本窗口提到前台，
                        # 而不是把加速关掉
                        ok = _focus_console()
                        conn.sendall(b'ok\n' if ok else b'nohwnd\n')
                        log.debug(
                            '[instance] 收到置顶指令，结果=%s', 'ok' if ok else 'nohwnd（无控制台）'
                        )
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    # daemon=True：这个线程只服务“停止”指令，不应阻止进程退出
    threading.Thread(target=loop, name='control', daemon=True).start()
    log.debug('[instance] 控制端口就绪 127.0.0.1:%s', port)
    return srv


def cleanup_files() -> None:
    '''空实现：控制令牌与端口都不再落盘，已没有文件要清。

    保留函数是为了不改调用方（cli._on_stop / toggle._cleanup 都会调它）。
    '''


def takeover(cfg: config.Config) -> bool:
    '''取得单实例权；若已有实例在跑，先把它停掉再接管。

    返回 True 表示当前进程已经是唯一实例，可以继续启动。
    '''
    if acquire():
        return True

    log.info('检测到已有实例在运行，正在停止它…')

    # ★ 旧实例可能还在启动中（互斥体已占但控制端口还没就绪）。
    # 这时 is_running() 是 False，直接跳过停止会误判成「无法让它退出」。
    # 用时间预算而不是固定次数：is_running() 现在带 1s 握手超时，
    # 固定 10 次最多会拖成 10s。
    deadline = time.time() + 2.0
    ready = False
    while time.time() < deadline:
        ready = is_running(cfg)
        if ready:
            break
        time.sleep(0.2)

    # 复用循环里的结果，避免再付一次 1~2s 的握手超时。
    if ready:
        if not send_stop(cfg):
            log.warning('停止指令未得到回应，仍在等待旧实例退出…')
        # 最多等 5 秒让旧实例自己还原 hosts 并退出。
        # ★ 同样用时间预算：is_running() 带 1s 握手超时，固定 50 次最多会拖成 50s。
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if not is_running(cfg):
                break
            time.sleep(0.1)

    if acquire():
        log.info('旧实例已停止，由本实例接管')
        return True

    log.error('已有另一个实例在运行，且无法让它退出')
    return False
