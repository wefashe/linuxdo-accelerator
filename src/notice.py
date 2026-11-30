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


def set_console_title(title: str) -> None:
    '''给控制台窗口设个标题，用户从任务栏能认出是什么程序。'''
    if os.name != 'nt':
        return
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(title)
    except (AttributeError, OSError):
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

    # 已经有真实控制台（--console 打包，或从终端启动）就直接用
    name = getattr(sys.stdout, 'name', '') or ''
    if name and name != 'nul':
        return sys.stdout

    try:
        kernel32 = ctypes.windll.kernel32
        if not kernel32.AllocConsole():
            return None
        kernel32.SetConsoleOutputCP(65001)  # UTF-8，否则中文日志是乱码
        kernel32.SetConsoleCP(65001)
        set_console_title('linux.do 加速器')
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
    _message_box(text, title, MB_ICONINFORMATION, timeout_ms=3000)


def error(text: str, title: str = 'linux.do 加速器') -> None:
    '''错误提示，需用户确认。'''
    log.error('%s', _one_line(text))
    _message_box(text, title, MB_ICONERROR)


def warn(text: str, title: str = 'linux.do 加速器') -> None:
    log.warning('%s', _one_line(text))
    _message_box(text, title, MB_ICONWARNING)
