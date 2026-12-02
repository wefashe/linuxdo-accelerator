'''用户提示：系统弹窗 + 按需创建控制台。

弹窗用于「控制台不可用」的场合：提权失败、--status、--uninstall 等。
成功提示 3 秒后自动消失（不打断），失败提示需要用户确认。

ensure_console() 负责在 --windowed 打包下、真正要跑代理时才创建控制台，
避免双击时先闪一个非管理员窗口、UAC 后再来第二个。
'''

from __future__ import annotations

import ctypes
import logging
import os
import sys

log = logging.getLogger(__name__)

_console_stream = None
_popups_enabled = True
_quiet = False


def has_console() -> bool:
    '''当前进程是否绑定了**真实控制台窗口**。

    只用操作系统层面的事实（GetConsoleWindow），不看 sys.stdout。
    为什么不用 stdout 判断：它的状态受太多东西影响，且每个环境都不一样：
      - --windowed 打包 → 是 None
      - cli._ensure_stdio() 又把它兜底成 devnull
      - VS Code 的 debugpy 把它换成没有 name 属性的对象
    这块已经因为「猜 stdout」出过三次问题，所以彻底换成 OS 事实。
    '''
    if os.name != 'nt':
        return sys.stdout is not None
    try:
        return bool(ctypes.windll.kernel32.GetConsoleWindow())
    except (AttributeError, OSError):
        return False


def is_dev_run() -> bool:
    '''是否「开发 / 终端」场景：日志能回到用户眼前，不需要开新窗口。

    ★ 判据只有两个，都不看 sys.stdout：
      ① sys.frozen —— 没打包就是源码运行，那必然是从终端或 IDE 起的
         （用户不可能凭空双击一个 .py）
      ② 打包后：看有没有真实控制台（在 cmd 里跑 exe 算终端场景）

    三种场景全覆盖：
      源码运行（VS Code / 命令行）  → frozen=False → True
      双击 exe                     → frozen=True + 无控制台 → False
      cmd 里跑 exe                 → frozen=True + 有控制台 → True
    '''
    if not getattr(sys, 'frozen', False):
        return True
    return has_console()


def set_quiet() -> None:
    '''切换到「静默子进程」模式：不开控制台、不弹窗，日志只写文件。

    用途：开发场景提权时，子进程的 stdout 回不到父进程的终端，
    与其 AllocConsole 开一个黑窗，不如安静地写文件，由父进程 tail 展示。
    '''
    global _quiet, _popups_enabled
    _quiet = True
    _popups_enabled = False


def disable_popups() -> None:
    '''切换到「前台开发模式」：只写日志，不再弹系统对话框。

    终端/IDE 里日志直接可见，再弹窗就是双重打扰（还抢焦点）。
    '''
    global _popups_enabled
    _popups_enabled = False


def set_console_title(title: str) -> None:
    '''给控制台窗口设个标题，用户从任务栏能认出是什么程序。'''
    if os.name != 'nt':
        return
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(title)
    except (AttributeError, OSError):
        pass


def _disable_quick_edit() -> None:
    '''关掉**自建控制台窗口**的「快速编辑」模式。

    只用于 AllocConsole 出来的窗口（双击 exe 的主路径）：那个窗口会
    长时间挂着给普通用户看日志，快速编辑一旦被拖选，所有 WriteConsole
    就被冻住，整屏日志停摆、看起来像程序死了（_AsyncConsoleStream 只是
    保住业务线程不被拖死，界面仍然不动）。代价是窗口内不能鼠标框选复制
    ——要复制日志请看日志文件。

    ★ 复用的外部终端（cmd / Windows Terminal）**故意不碰**：那条路径
      是调试场景，本来就不该长时间挂着，用户更需要能框选复制日志；
      而且改了用户的终端设置还得负责还原，不值得。

    ★ ENABLE_QUICK_EDIT_MODE 是**输入**模式位（GetConsoleMode /
      SetConsoleMode 对输入句柄用），拿输出句柄设置是无效的；
      所以这里开 CONIN$，而不是 GetStdHandle(STD_OUTPUT_HANDLE)。
    '''
    ENABLE_QUICK_EDIT_MODE = 0x0040
    ENABLE_EXTENDED_FLAGS = 0x0080
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    try:
        # 句柄返回值必须显式声明为指针（默认 int 在 64 位下会截断）；
        # 用独立实例，不影响 has_console / set_console_title 用的
        # ctypes.windll.kernel32 的默认签名。
        k32 = ctypes.WinDLL('kernel32')
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ]
        k32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]

        # 开 CONIN$：快速编辑是输入模式位，输出句柄上设置无效；
        # 比 GetStdHandle(-10) 稳——stdin 被重定向时仍能拿到真控制台。
        handle = k32.CreateFileW(
            'CONIN$', GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None,
        )
        if not handle or handle == ctypes.c_void_p(-1).value:
            return
        try:
            mode = ctypes.c_uint32()
            if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
                return
            k32.SetConsoleMode(
                handle,
                (mode.value | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE,
            )
        finally:
            k32.CloseHandle(handle)
    except (AttributeError, OSError):
        # 非 Windows / 拿不到控制台：不应影响程序启动
        pass


def ensure_console():
    '''按需创建控制台窗口，返回可写的流；拿不到返回 None。

    为什么要“按需”：打包成 --windowed 时程序本身没有窗口，双击后会
    先闪一个非管理员进程的窗口、UAC 后再出现另一个——很难看。
    改为全程无窗口，只在真正要跑代理（已提权）时才 AllocConsole，
    于是用户只会看到**一个**控制台。
    '''
    global _console_stream
    if _console_stream is not None:
        return _console_stream
    if os.name != 'nt':
        return None

    # 静默模式：提权子进程不开控制台（日志写文件，由父进程 tail 展示）
    if _quiet:
        return None

    # 已经有真实控制台（命令行 / cmd 里跑 exe）就直接复用，不再另开一个。
    # 用 GetConsoleWindow 判断，不看 sys.stdout 的状态（原因见 has_console）。
    # ★ 这里**不动**快速编辑：调试场景需要框选复制日志（见 _disable_quick_edit）。
    if has_console():
        out = sys.stdout
        if out is not None:
            return out

    try:
        kernel32 = ctypes.windll.kernel32
        if not kernel32.AllocConsole():
            return None
        kernel32.SetConsoleOutputCP(65001)  # UTF-8，否则中文日志是乱码
        kernel32.SetConsoleCP(65001)
        set_console_title('linux.do 加速器')
        # 拖选即冻结输出的根源就在这里，必须在开窗后立刻关掉
        _disable_quick_edit()
        _console_stream = open('CONOUT$', 'w', encoding='utf-8', buffering=1, errors='replace')
        sys.stdout = _console_stream
        sys.stderr = _console_stream
        return _console_stream
    except (OSError, AttributeError) as e:
        log.debug('创建控制台失败: %s', e)
        return None


MB_ICONINFORMATION = 0x40
MB_ICONERROR = 0x10
MB_ICONWARNING = 0x30
MB_SETFOREGROUND = 0x10000


def _message_box(text: str, title: str, flags: int, timeout_ms: int = 0) -> None:
    try:
        user32 = ctypes.windll.user32
        if timeout_ms:
            # MessageBoxTimeoutW 未在文档中公开，但 user32 稳定提供；
            # 缺它时回退到普通 MessageBox，避免直接崩。
            try:
                user32.MessageBoxTimeoutW(0, text, title, flags, 0, timeout_ms)
                return
            except (AttributeError, OSError):
                pass
        user32.MessageBoxW(0, text, title, flags | MB_SETFOREGROUND)
    except (AttributeError, OSError) as e:
        log.debug('弹窗失败: %s', e)


def _one_line(text: str) -> str:
    '''弹窗是多行显示，但日志应该一行一条，否则控制台结构会被打乱。'''
    return ' / '.join(p.strip() for p in text.splitlines() if p.strip())


def info(text: str, title: str = 'linux.do 加速器') -> None:
    '''成功提示，3 秒后自动关闭。'''
    log.info('%s', _one_line(text))
    if _popups_enabled:
        _message_box(text, title, MB_ICONINFORMATION, timeout_ms=3000)


def error(text: str, title: str = 'linux.do 加速器') -> None:
    '''错误提示，需用户确认。'''
    log.error('%s', _one_line(text))
    if _popups_enabled:
        _message_box(text, title, MB_ICONERROR)


def warn(text: str, title: str = 'linux.do 加速器') -> None:
    log.warning('%s', _one_line(text))
    if _popups_enabled:
        _message_box(text, title, MB_ICONWARNING)
