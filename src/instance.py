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

无论用哪个，都会把**实际端口**写进 control.port 文件。
否则"停止已有实例"就找不到入口——这正是之前的一个真实缺陷：
命令行启动的实例压根没建控制通道，变成了只能强杀的僵尸。
'''

from __future__ import annotations

import logging
import os
import secrets
import socket
import threading
import time
from pathlib import Path

import config

log = logging.getLogger(__name__)

# 互斥体名字。
# 前缀 "Local\" 表示作用域是当前登录会话 —— 不同 Windows 用户
# 可以各自跑一个实例（他们各有自己的 hosts 和证书，互不干扰）。
MUTEX_NAME = 'Local\\LinuxDoAcceleratorInstance'
_ERROR_ALREADY_EXISTS = 183

# 保存句柄，防止被垃圾回收；同时用于判断"本进程是否已持有"
_handle = None

# 控制通道用到的两个文件名
TOKEN_FILE = 'control.token'
PORT_FILE = 'control.port'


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
            log.debug('互斥体已存在，说明已有实例在运行')
            return False

        if not handle:
            # 创建失败（句柄为 NULL）：放行，但不假装自己拿到了锁
            # 技术细节（GetLastError 码）只进文件，用户看不懂也做不了什么
            log.debug(
                '创建单实例互斥体失败（GetLastError=%s），本次不做互斥保护',
                kernel32.GetLastError(),
            )
            return True

        _handle = handle
        log.debug('已获得单实例互斥体')
        return True
    except (AttributeError, OSError) as e:
        # 拿不到锁不该让程序完全不能用：放行，但留下记录
        log.debug('单实例锁不可用（%s），本次不做互斥保护', e)
        return True


# ═══════════════════════════════════════════════════════════════════
# 二、控制通道：让实例随时能被停掉
# ═══════════════════════════════════════════════════════════════════


def _token_path() -> Path:
    '''控制令牌文件路径（每个实例随机生成，退出时删除）。'''
    return config.data_dir() / TOKEN_FILE


def _port_path() -> Path:
    '''控制端口文件路径（写的是**实际**端口：固定端口被占时会回退到随机端口）。'''
    return config.data_dir() / PORT_FILE


def read_token() -> str:
    '''读当前实例写入的令牌。没有则返回空串。'''
    try:
        return _token_path().read_text('utf-8').strip()
    except OSError:
        return ''


def control_port(cfg: config.Config) -> int:
    '''读实际使用的控制端口。

    不能直接用 cfg.control_port：那个固定端口可能被占用，
    启动时会回退到系统分配的随机端口。
    '''
    try:
        return int(_port_path().read_text('utf-8').strip())
    except (OSError, ValueError):
        return cfg.control_port


def is_running(cfg: config.Config) -> bool:
    '''能否连上控制端口——能连上说明常驻实例还活着。'''
    try:
        with socket.create_connection(('127.0.0.1', control_port(cfg)), timeout=1):
            return True
    except OSError:
        return False


def send_stop(cfg: config.Config) -> bool:
    '''让已运行的实例优雅退出（它会自己还原 hosts 并删掉控制文件）。'''
    token = read_token()
    try:
        with socket.create_connection(('127.0.0.1', control_port(cfg)), timeout=2) as s:
            s.sendall(f'stop {token}\n'.encode())
            s.settimeout(3)
            # 必须等对端回 'bye' 才算真的受理：只把字节发出去不代表它处理了
            # （可能端口被别的程序占着，或它正卡在别处）。
            return b'bye' in s.recv(64)
    except OSError as e:
        log.debug('发送停止指令失败: %s', e)
        return False


def serve_control(cfg: config.Config, on_stop):
    '''启动控制端口监听，收到"停止"指令时调用 on_stop。

    返回监听 socket；彻底失败时返回 None。
    on_stop 里应该完成清理并让进程退出。
    '''
    # 128 位随机令牌：本机任何程序都能连 127.0.0.1，靠它防止别人误发指令关掉加速器
    token = secrets.token_hex(16)
    try:
        _token_path().write_text(token, 'utf-8')
    except OSError as e:
        log.debug('写入控制令牌失败: %s', e)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR：避免上一实例刚退出时端口还在 TIME_WAIT，
    # 导致重启时 bind 失败（Windows 上这个现象很常见）。
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    port = cfg.control_port
    try:
        srv.bind(('127.0.0.1', port))
    except OSError:
        # 固定端口被别的软件占了 → 让系统分配一个空闲端口
        try:
            srv.bind(('127.0.0.1', 0))
            port = srv.getsockname()[1]
            log.debug('控制端口 %s 被占用，改用 %s', cfg.control_port, port)
        except OSError as e:
            srv.close()
            # 失败原因（OSError）进文件；用户侧提示由 cli 统一给出
            log.debug('无法绑定任何控制端口: %s', e)
            return None

    try:
        _port_path().write_text(str(port), 'utf-8')
    except OSError as e:
        log.debug('写入控制端口失败: %s', e)

    # backlog 取小值就够：正常情况只会有一个客户端来发“停止”
    srv.listen(8)

    def loop() -> None:
        '''收连接 → 验指令与令牌 → 合法 stop 就调 on_stop 并退出循环。'''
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
                if len(parts) == 2 and parts[0] == 'stop' and parts[1] == token:
                    conn.sendall(b'bye\n')
                    log.info('收到停止指令，正在还原…')
                    on_stop()
                    return
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    # daemon=True：这个线程只服务“停止”指令，不应阻止进程退出
    threading.Thread(target=loop, name='control', daemon=True).start()
    log.debug('控制端口就绪 127.0.0.1:%s', port)
    return srv


def cleanup_files() -> None:
    '''删掉令牌与端口文件（实例退出时调用）。'''
    for p in (_token_path(), _port_path()):
        try:
            p.unlink()
        except OSError:
            pass


def takeover(cfg: config.Config) -> bool:
    '''取得单实例权；若已有实例在跑，先把它停掉再接管。

    返回 True 表示当前进程已经是唯一实例，可以继续启动。
    '''
    if acquire():
        return True

    log.info('检测到已有实例在运行，正在停止它…')

    # ★ 旧实例可能还在启动中（互斥体已占但 control.port 还没写）。
    # 这时 is_running() 是 False，直接跳过停止会误判成「无法让它退出」。
    # 给它几秒时间把控制通道就绪，或者自己退出。
    for _ in range(10):
        if is_running(cfg):
            break
        time.sleep(0.2)

    if is_running(cfg):
        if not send_stop(cfg):
            log.warning('停止指令未得到回应，仍在等待旧实例退出…')
        # 最多等 5 秒让旧实例自己还原 hosts 并退出
        for _ in range(50):
            if not is_running(cfg):
                break
            time.sleep(0.1)

    if acquire():
        log.info('旧实例已停止，由本实例接管')
        return True

    log.error('已有另一个实例在运行，且无法让它退出')
    return False
