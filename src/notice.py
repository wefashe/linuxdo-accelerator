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
import unicodedata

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
        log.debug('has_console: 非 Windows 平台，按 stdout 判断 -> %s', sys.stdout is not None)
        return sys.stdout is not None
    try:
        kernel32 = ctypes.windll.kernel32
        # 句柄必须按指针取值：默认 c_int 在 64 位下可能截断，
        # 日志里的句柄值就对不上了（这个函数只在这里用，改 restype 不影响其它调用）。
        kernel32.GetConsoleWindow.restype = ctypes.c_void_p
        hwnd = kernel32.GetConsoleWindow()
        log.debug('has_console: 检查是否存在控制台窗口 hwnd=0x%X -> %s', hwnd or 0, bool(hwnd))
        return bool(hwnd)
    except (AttributeError, OSError) as e:
        log.debug('has_console: 查询控制台窗口失败（%s），按无控制台处理 -> False', e)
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
    frozen = bool(getattr(sys, 'frozen', False))
    if not frozen:
        log.debug('is_dev_run: 源码运行（未打包），算作开发场景 -> True')
        return True
    has = has_console()
    log.debug('is_dev_run: 已打包，是否附有控制台=%s -> 开发场景=%s', has, has)
    return has


def set_quiet() -> None:
    '''切换到「静默子进程」模式：不开控制台、不弹窗，日志只写文件。

    用途：开发场景提权时，子进程的 stdout 回不到父进程的终端，
    与其 AllocConsole 开一个黑窗，不如安静地写文件，由父进程 tail 展示。
    '''
    global _quiet, _popups_enabled
    _quiet = True
    _popups_enabled = False
    log.debug('set_quiet: 已切到静默模式（不开控制台、不弹窗）')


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

    ★ 为什么连 ENABLE_MOUSE_INPUT 也一起清：
      鼠标滚轮本质上也是一条鼠标事件。MOUSE_INPUT 开着时，conhost 会把
      它转成 MOUSE_EVENT 记录丢进输入缓冲区——而本程序从不读输入，
      这些事件就直接被丢弃，**滚轮因此失效**（缓冲区里有 9000 行也翻不动）。
      QuickEdit 开着时之所以能滚，是因为 conhost 的快速编辑逻辑先接管了
      鼠标。清掉 MOUSE_INPUT 后，滚轮重新归 conhost 自己处理，
      日志窗口就能用滚轮上下翻看了。
    '''
    ENABLE_QUICK_EDIT_MODE = 0x0040
    ENABLE_EXTENDED_FLAGS = 0x0080
    ENABLE_MOUSE_INPUT = 0x0010
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    try:
        # 句柄返回值必须显式声明为指针（默认 int 在 64 位下会截断）；
        # 用独立实例，不影响 has_console / set_console_title 用的
        # ctypes.windll.kernel32 的默认签名。
        # use_last_error 只为失败时能记下 Win32 错误码，便于排错。
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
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
            log.debug('quickedit: 拿不到控制台输入句柄（err=%s），本次不关快速编辑',
                      ctypes.get_last_error())
            return
        try:
            mode = ctypes.c_uint32()
            if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
                log.debug('quickedit: 读不到控制台输入模式（err=%s），本次不关快速编辑',
                          ctypes.get_last_error())
                return
            new_mode = (
                (mode.value | ENABLE_EXTENDED_FLAGS)
                & ~ENABLE_QUICK_EDIT_MODE
                & ~ENABLE_MOUSE_INPUT
            )
            ok = bool(k32.SetConsoleMode(handle, new_mode))
            log.debug(
                'quickedit: %s（拖选不会再冻结日志，滚轮可上下翻） '
                '模式 0x%X -> 0x%X 原QE=%s 现QE=%s 原鼠标输入=%s 现鼠标输入=%s 句柄=0x%X%s',
                '已关闭快速编辑' if ok else '关闭快速编辑失败',
                mode.value, new_mode,
                bool(mode.value & ENABLE_QUICK_EDIT_MODE),
                bool(new_mode & ENABLE_QUICK_EDIT_MODE),
                bool(mode.value & ENABLE_MOUSE_INPUT),
                bool(new_mode & ENABLE_MOUSE_INPUT),
                handle,
                '' if ok else ' err=%s' % ctypes.get_last_error(),
            )
        finally:
            k32.CloseHandle(handle)
    except (AttributeError, OSError) as e:
        # 非 Windows / 拿不到控制台：不应影响程序启动
        log.debug('quickedit: 关闭快速编辑时出错（%s: %s），已忽略，不影响启动',
                  type(e).__name__, e)


def ensure_console():
    '''按需创建控制台窗口，返回可写的流；拿不到返回 None。

    为什么要“按需”：打包成 --windowed 时程序本身没有窗口，双击后会
    先闪一个非管理员进程的窗口、UAC 后再出现另一个——很难看。
    改为全程无窗口，只在真正要跑代理（已提权）时才 AllocConsole，
    于是用户只会看到**一个**控制台。
    '''
    global _console_stream
    if _console_stream is not None:
        log.debug('ensure_console: 已有可用的日志输出流，直接复用')
        return _console_stream
    if os.name != 'nt':
        log.debug('ensure_console: 非 Windows 平台，不创建控制台 -> None')
        return None

    # 静默模式：提权子进程不开控制台（日志写文件，由父进程 tail 展示）
    if _quiet:
        log.debug('ensure_console: 静默模式（提权子进程），日志交给父进程显示 -> None')
        return None

    # 已经有真实控制台（命令行 / cmd 里跑 exe）就直接复用，不再另开一个。
    # 用 GetConsoleWindow 判断，不看 sys.stdout 的状态（原因见 has_console）。
    # ★ 这里**不动**快速编辑：调试场景需要框选复制日志（见 _disable_quick_edit）。
    if has_console():
        log.debug('ensure_console: 已有控制台窗口，复用它（调试场景，不改交互模式）')
        _enable_vt_mode()  # 复用终端也尝试开颜色，失败无影响
        out = sys.stdout
        if out is not None:
            return out
        log.debug('ensure_console: 虽有控制台窗口但 stdout 不可用，改走新建控制台')

    try:
        kernel32 = ctypes.windll.kernel32
        if not kernel32.AllocConsole():
            log.debug('ensure_console: 新建控制台失败 -> None（日志只写文件）')
            return None
        log.debug('ensure_console: 已新建控制台窗口 hwnd=0x%X', kernel32.GetConsoleWindow())
        kernel32.SetConsoleOutputCP(65001)  # UTF-8，否则中文日志是乱码
        kernel32.SetConsoleCP(65001)
        set_console_title('linux.do 加速器')
        # 拖选即冻结输出的根源就在这里，必须在开窗后立刻关掉
        _disable_quick_edit()
        _enable_vt_mode()  # 先开 ANSI，banner 才能上色
        _console_stream = open('CONOUT$', 'w', encoding='utf-8', buffering=1, errors='replace')
        sys.stdout = _console_stream
        sys.stderr = _console_stream
        log.debug('ensure_console: 日志输出已接到新控制台（窗口已就绪）')
        return _console_stream
    except (OSError, AttributeError) as e:
        log.debug('ensure_console: 创建控制台失败（%s: %s），日志只写文件', type(e).__name__, e)
        return None


MB_ICONINFORMATION = 0x40
MB_ICONERROR = 0x10
MB_ICONWARNING = 0x30
MB_SETFOREGROUND = 0x10000


def _message_box(text: str, title: str, flags: int, timeout_ms: int = 0) -> None:
    '''弹系统消息框；timeout_ms > 0 时自动关闭（不需要用户点确定）。'''
    try:
        user32 = ctypes.windll.user32
        if timeout_ms:
            # MessageBoxTimeoutW 未在文档中公开，但 user32 稳定提供；
            # 缺它时回退到普通 MessageBox，避免直接崩。
            try:
                # 参数：父窗口(0 = 无)、正文、标题、图标/按钮标志、
                #      语言 ID(0 = 默认)、超时毫秒
                user32.MessageBoxTimeoutW(0, text, title, flags, 0, timeout_ms)
                return
            except (AttributeError, OSError):
                pass
        # MB_SETFOREGROUND：把窗口带到前台，否则可能藏在浏览器后面、用户看不到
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


# ANSI 颜色是否可用。AllocConsole / 复用终端时尝试开启，
# 开启失败（旧版 conhost）就退回纯文本 banner，不会把转义序列喷到屏幕上。
_vt_enabled = False


def _enable_vt_mode() -> bool:
    '''给控制台开启 ANSI 转义（ENABLE_VIRTUAL_TERMINAL_PROCESSING）。

    Windows 10 1511 起支持。开启后 \\x1b[...m 才会被解释成颜色，
    否则会原样显示成乱码。只在真正的控制台窗口里有效，重定向到文件时
    GetConsoleMode 会失败，此时返回 False 就够了。
    '''
    global _vt_enabled
    if _vt_enabled:
        return True
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)):
            log.debug('vt: 读不到控制台输出模式（err=%s）', ctypes.get_last_error())
            return False
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        if not k32.SetConsoleMode(ctypes.c_void_p(handle), mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING):
            log.debug('vt: 设置输出模式失败（err=%s）', ctypes.get_last_error())
            return False
        _vt_enabled = True
        log.debug('vt: 已开启 ANSI 转义（banner 可用颜色）')
        return True
    except (AttributeError, OSError) as e:
        log.debug('vt: 开启 ANSI 转义失败（%s: %s），banner 用纯文本', type(e).__name__, e)
        return False


def banner(stream, version: str = '') -> None:
    '''在控制台最前面打一块标题（居中 + 标题高亮，不带时间戳）。

    不走 logging：控制台 Formatter 会给每行加 'HH:MM:SS  ' 前缀，
    标题块就不成块了。代价是它不进日志文件。

    为什么是 72 列：请求行总宽就是这个数，banner 与它共享右边界。
      '[%d] ' (6) + '%-4s ' (5) + '%-30s' (30) + ' ' (1)
      + '%7.2fs' (8) + '  %10s' (12) = 62，加时间戳 10 = 72。
    改 proxy 那边请求行的列宽时，这里的 72 要同步。

    双线顶格铺满 72 列：日志行左侧 10 列是时间戳，banner 若也缩进，
    左上角会空出一块。

    标题居中：按显示宽度算（中文占 2 列），否则居中会偏左。

    标题行可选带版本（`vX.Y.Z`）：版本号用 ANSI 暗色（视觉上更小），
    与标题一起按显示宽度居中，不改变 72 列边界与其它行的对齐。

    高亮：_vt_enabled 为真时把标题文字刷成亮青加粗（前景色，不铺背景）。
    早期试过整行青底黑字，但那条色带比日志本身还抢眼，标题反而不够清晰。
    旧版 conhost 开不了 VT 时自动退回纯文本，不会把转义序列喷到屏幕上。

    stream 由调用方保证非 None（ensure_console 拿不到控制台时根本不会走到这里）。
    '''
    width = 72
    title = 'LinuxDo 加速器'
    rule = '═' * width
    # 显示宽度：中文占 2 列。用 len() 会算成 11，标题就会偏右
    tw = sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in title)
    # 版本号用暗色（视觉上「小字」），ASCII 宽度即字符数；
    # 读取失败时 `app_version()` 已回退初始版本，这里只处理「没传版本」。
    label = f'v{version}' if version else ''
    gap = 2 if label else 0
    vw = len(label)
    total = tw + gap + vw
    left = (width - total) // 2
    if _vt_enabled:
        shown_title = f'\x1b[1;96m{title}\x1b[0m'
        shown_ver = f'\x1b[2m{label}\x1b[0m' if label else ''
    else:
        shown_title = title
        shown_ver = label
    bar = ' ' * left + shown_title + (' ' * gap) + shown_ver + ' ' * (width - total - left)
    try:
        stream.write(f'{rule}\n{bar}\n{rule}\n')
        stream.flush()
    except (OSError, ValueError) as e:
        log.debug('banner 写控制台失败: %s', e)


def error(text: str, title: str = 'linux.do 加速器') -> None:
    '''错误提示，需用户确认。

    与 info 的区别只有两点：图标不同、**不设超时**。
    错误必须让人看见并主动点掉，不能自己消失。
    '''
    log.error('%s', _one_line(text))
    if _popups_enabled:
        _message_box(text, title, MB_ICONERROR)


def warn(text: str, title: str = 'linux.do 加速器') -> None:
    '''警告提示（同样不自动关闭）。'''
    log.warning('%s', _one_line(text))
    if _popups_enabled:
        _message_box(text, title, MB_ICONWARNING)
