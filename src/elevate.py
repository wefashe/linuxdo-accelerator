'''管理员权限检测与自我提权。

改 hosts、装根证书都需要管理员。双击启动时若无权限，弹 UAC 把自己
重新拉起来一份提权实例，然后当前进程退出。
'''

from __future__ import annotations

import ctypes
import logging
import sys
from pathlib import Path

log = logging.getLogger(__name__)


def is_admin() -> bool:
    '''当前进程是否具备管理员权限。'''
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _quote(s: str) -> str:
    return f'"{s}"' if ' ' in s else s


def _entry_script() -> Path:
    '''找到项目根的 main.py。

    源码模式下 elevate.py 在 src/ 下，直接取 __file__ 的父目录会
    指向不存在的 src/main.py，提权重启会静默失败。向上找。
    '''
    here = Path(__file__).resolve().parent
    for candidate in (here, *here.parents):
        if (candidate / 'main.py').exists():
            return candidate / 'main.py'
    return here / 'main.py'


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    '''以管理员身份重启自身。成功发起返回 True（调用方应立刻退出）。

    打包后 sys.executable 就是 exe 本身；源码运行时是 python.exe，
    需要把 main.py 路径放在参数最前面。
    '''
    if getattr(sys, 'frozen', False):
        exe = sys.executable
        params: list[str] = []
    else:
        exe = sys.executable
        params = [str(_entry_script())]
    params.extend(extra_args or [])
    arg_line = ' '.join(_quote(p) for p in params)
    log.debug('申请管理员权限重启: %s %s', exe, arg_line)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, arg_line, None, 1)
        # ShellExecuteW 返回 > 32 表示成功
        if rc <= 32:
            log.error('提权未发起，ShellExecuteW 返回 %s（5=拒绝访问，1223=用户取消）', rc)
            return False
        return True
    except (AttributeError, OSError) as e:
        log.error('提权失败: %s', e)
        return False
