'''hosts 文件写入与还原。

把 proxy_domains 指向本地监听地址，让浏览器/系统把请求交给本地代理。
写入前备份，清理时精确移除自己加的块（带标记，避免动到别人的条目）。
'''

from __future__ import annotations

import os
import shutil
from pathlib import Path

BEGIN = '# >>> linux-test BEGIN >>>'
END = '# <<< linux-test END <<<'


def hosts_path() -> Path:
    if os.name == 'nt':
        root = os.environ.get('SystemRoot', r'C:\Windows')
        return Path(root) / 'System32' / 'drivers' / 'etc' / 'hosts'
    return Path('/etc/hosts')


def backup_path() -> Path:
    return hosts_path().with_name('hosts.linux-test.bak')


def is_admin() -> bool:
    if os.name == 'nt':
        import ctypes

        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0  # type: ignore[attr-defined]


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return path.read_text('utf-8', errors='replace').splitlines()


def current_block(lines: list[str]) -> list[str]:
    '''取出本工具写入的区块内容（不含标记行）。'''
    if BEGIN not in lines or END not in lines:
        return []
    i, j = lines.index(BEGIN), lines.index(END)
    return lines[i + 1 : j] if i < j else []


def strip_block(lines: list[str]) -> list[str]:
    if BEGIN not in lines or END not in lines:
        return lines
    i, j = lines.index(BEGIN), lines.index(END)
    return lines[:i] + lines[j + 1 :]


def apply(domains: list[str], ip: str, extra_hosts: list[str] | None = None) -> tuple[bool, str]:
    '''写入 hosts。返回 (是否成功, 说明)。'''
    if not is_admin():
        return False, '需要管理员/root 权限才能修改 hosts'
    path = hosts_path()
    bak = backup_path()
    if not bak.exists() and path.exists():
        shutil.copy2(path, bak)
    lines = strip_block(_read_lines(path))
    block = [BEGIN]
    targets = list(domains) + list(extra_hosts or [])
    for d in targets:
        block.append(f'{ip}\t{d}')
    block.append(END)
    while lines and not lines[-1].strip():
        lines.pop()
    new = '\n'.join(lines + ([''] if lines else []) + block) + '\n'
    try:
        path.write_text(new, 'utf-8')
    except PermissionError:
        return False, f'无权限写入 {path}'
    return True, f'已写入 {len(targets)} 条记录 -> {ip}'


def revert() -> tuple[bool, str]:
    '''移除本工具写的内容，恢复到备份（若备份存在）。'''
    if not is_admin():
        return False, '需要管理员/root 权限才能修改 hosts'
    path = hosts_path()
    if not path.exists():
        return True, 'hosts 不存在，无需清理'
    lines = _read_lines(path)
    if BEGIN not in lines:
        return True, 'hosts 中没有本工具的记录'
    new = '\n'.join(strip_block(lines)) + '\n'
    try:
        path.write_text(new, 'utf-8')
    except PermissionError:
        return False, f'无权限写入 {path}'
    return True, '已从 hosts 移除本工具的记录'


def describe() -> str:
    lines = _read_lines(hosts_path())
    block = current_block(lines)
    if not block:
        return f'{hosts_path()}: 无本工具记录'
    return f'{hosts_path()}: 当前写入 {len(block)} 条\n  ' + '\n  '.join(block)


def hint_elevate() -> str:
    '''提示用户如何以管理员身份重跑。'''
    if os.name == 'nt':
        return '请以管理员身份打开 PowerShell 后重试（右键 -> 以管理员身份运行）'
    return '请用 sudo 重试，例如: sudo python -m linux_test hosts on'
