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
        # 非 Windows，或 shell32 调用被安全软件拦：一律当成“没有权限”。
        # 宁可多走一次提权流程（顶多多一个 UAC 提示），也不要误判成有权限、
        # 然后去改 hosts / 证书库却静默失败——那种失败比多弹一次窗难查得多。
        return False


def _quote(s: str) -> str:
    '''给含空格的参数加双引号。'''
    # 这些参数最后会被拼成**一条命令行字符串**交给 ShellExecuteW，
    # 路径里的空格（如 C:\Program Files\...）不加引号会被当成两个参数。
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


def _windowless_python() -> str:
    '''源码运行时优先用 pythonw.exe（无控制台版本）。

    ★ 为什么必须这样做：
      python.exe 是**控制台程序**。用 ShellExecuteW('runas') 拉起它时，
      Windows 会给这个提权后的新进程**新分配一个控制台窗口**。
      那个窗口跟我们自己的 AllocConsole() 完全无关，--quiet 也关不掉它——
      结果就是「在 VS Code 里跑一下，却莫名弹出一个黑窗口」。

    pythonw.exe 是同一套解释器的无控制台版本，用它可以彻底避免这个现象。
    找不到时（罕见）退回 python.exe，至少程序还能跑。
    '''
    p = Path(sys.executable)
    if p.name.lower() == 'python.exe':
        pw = p.with_name('pythonw.exe')
        if pw.exists():
            return str(pw)
    return sys.executable


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    '''以管理员身份重启自身。成功发起返回 True（调用方应立刻退出）。

    打包后 sys.executable 就是 exe 本身（本来就是 GUI 子系统，不会多开窗口）；
    源码运行时是 python.exe，要换成 pythonw.exe，否则提权后 Windows
    会给它单开一个控制台（详见 _windowless_python）。
    '''
    if getattr(sys, 'frozen', False):
        exe = sys.executable
        params: list[str] = []
    else:
        exe = _windowless_python()
        params = [str(_entry_script())]
    params.extend(extra_args or [])
    # ShellExecuteW 只接受一条命令行字符串（不是参数数组），
    # 所以这里自己拼，并对含空格的项加引号。
    arg_line = ' '.join(_quote(p) for p in params)
    log.debug('[elevate] 申请管理员权限重启: %s %s', exe, arg_line)
    try:
        # 参数依次：父窗口(None)、动作(runas = 触发 UAC 提权)、
        #          可执行文件、命令行参数、工作目录(None = 继承)、
        #          显示方式(1 = SW_SHOWNORMAL)
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', exe, arg_line, None, 1)
        # ShellExecuteW 返回 > 32 表示成功（这是 Win32 历史上的惯例：
        # 小数值都是错误码，比如 5 = 拒绝访问，1223 = 用户点了“取消”）
        if rc <= 32:
            # Win32 错误码只进文件；用户侧提示由调用方给（“已取消”/“需要管理员权限”）
            log.debug('[elevate] 提权未发起，ShellExecuteW 返回 %s（5=拒绝访问，1223=用户取消）', rc)
            return False
        return True
    except (AttributeError, OSError) as e:
        log.debug('[elevate] 提权失败: %s', e)
        return False
