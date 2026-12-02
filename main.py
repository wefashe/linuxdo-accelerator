'''入口：python main.py <子命令>'''

from __future__ import annotations

import sys
from pathlib import Path


def _bootstrap() -> None:
    '''把 src/ 挂到模块搜索路径上。

    源码都平铺在 src/ 下（没有做成包，因此不能用相对导入），
    所以入口需要先把它加进 sys.path，cli/config 等才能被 import。
    打包成 exe 后模块已被冻结，这一步要跳过。
    '''
    if getattr(sys, 'frozen', False):
        return
    src = Path(__file__).resolve().parent / 'src'
    if src.is_dir() and str(src) not in sys.path:
        sys.path.insert(0, str(src))


_bootstrap()

# 必须在 _bootstrap() 之后导入：它先把 src/ 挂到 sys.path，否则找不到 cli。
# 下一行的 noqa 不是疏忽，是引导顺序决定的（见 _bootstrap 的说明）。
from cli import main  # noqa: E402

if __name__ == '__main__':
    raise SystemExit(main())

# .venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --windowed --paths src --icon assets/icon.ico --version-file version_info.txt --name "LinuxDo加速器" --collect-binaries utls --exclude-module tkinter --exclude-module unittest --exclude-module pydoc --exclude-module setuptools --exclude-module pip --exclude-module pkg_resources --noupx --optimize 2 --log-level INFO --distpath dist main.py
# win + R -> certmgr.msc -> 受信任的根证书颁发机构