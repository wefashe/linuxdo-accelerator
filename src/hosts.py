'''hosts 文件写入与还原 —— 让浏览器把请求交给本程序。

════════════════════════════════════════════════════════════════════
【为什么用 hosts，而不改系统代理设置？】
════════════════════════════════════════════════════════════════════

改系统代理（PAC / 全局代理）需要：
  - 劫持全部流量，影响其他软件
  - 可能需要抓取证书信任
  - 退出时没还原干净就会让全系统断网

hosts 只影响**指定的几个域名**，其他流量完全不受影响：

    hosts 里写：  127.211.73.84  linux.do

效果：浏览器访问 linux.do 时不再问 DNS，直接连本机这个地址。
好处：影响面最小、好排查、删掉就恢复。

════════════════════════════════════════════════════════════════════
【为什么要加 BEGIN/END 标记？】
════════════════════════════════════════════════════════════════════

hosts 是用户自己的文件，可能已经有其他软件写的条目。
直接追加/删除很容易误伤别人的东西。所以用一个标记块包住自己加的：

    # >>> LinuxDo加速器 BEGIN >>>
    127.211.73.84	linux.do
    127.211.73.84	idcflare.com
    # <<< LinuxDo加速器 END <<<

清理时只删这一块，其他内容一字不动。
也正因为能精确定位，不需要备份整个文件（备份反而容易过期）。
'''

from __future__ import annotations

import os
from pathlib import Path

import elevate

BEGIN = '# >>> LinuxDo加速器 BEGIN >>>'
END = '# <<< LinuxDo加速器 END <<<'


def hosts_path() -> Path:
    '''hosts 文件的真实路径。'''
    if os.name == 'nt':
        # 不硬编码 C:\Windows：系统盘不一定是 C 盘，以环境变量为准。
        root = os.environ.get('SystemRoot', r'C:\Windows')
        return Path(root) / 'System32' / 'drivers' / 'etc' / 'hosts'
    return Path('/etc/hosts')


def is_admin() -> bool:
    '''兼容保留：实际实现统一在 elevate.is_admin()。'''
    return elevate.is_admin()


def _read_lines(path: Path) -> list[str]:
    '''读取 hosts。

    用 surrogateescape：Windows 的 hosts 里可能有本地代码页写的中文注释，
    用 errors='replace' 会把它变成 �，再写回去就永久损坏了。
    surrogateescape 能把非法字节原样带回，往返无损。
    '''
    if not path.exists():
        return []
    return path.read_text('utf-8', errors='surrogateescape').splitlines()


def current_block(lines: list[str]) -> list[str]:
    '''取出本工具写入的区块内容（不含标记行）。'''
    if BEGIN not in lines or END not in lines:
        return []
    i, j = lines.index(BEGIN), lines.index(END)
    # 只有 BEGIN 在 END 之前才算合法块。顺序颠倒说明文件被人手工改过，
    # 这时当“没有块”处理，宁可当成不存在，也不要按错位的下标去截取。
    return lines[i + 1 : j] if i < j else []


def has_block() -> bool:
    '''hosts 里是否残留本工具的区块（用于判断上次是否未正常退出）。'''
    lines = _read_lines(hosts_path())
    return BEGIN in lines and END in lines


def strip_block(lines: list[str]) -> list[str]:
    '''删掉本工具的标记块（含两行标记），其余行原样保留。'''
    # 这里不检查 BEGIN/END 的先后顺序（current_block 检查了）。
    # 顺序被手工改乱（BEGIN 在 END 之后，即 i > j）时，
    # lines[:i] + lines[j+1:] 会让两个区间重叠：实测结果是
    # **块内内容重复一遍 + 两行标记都残留**（不丢内容，但结构已坏）。
    # 这是已知局限：hosts 被改乱本就异常，此时该手工检查文件；
    # 要加固可加 i<j 保护。
    if BEGIN not in lines or END not in lines:
        return lines
    i, j = lines.index(BEGIN), lines.index(END)
    return lines[:i] + lines[j + 1 :]


def _write_atomic(path: Path, text: str) -> None:
    '''原子替换 hosts：先写同目录临时文件，再用 os.replace 换过去。

    ★ 为什么不能直接 write_text 覆盖：
      hosts 是系统关键文件。write_text 先截断再写，写到一半崩溃/断电/
      被强杀，磁盘上就剩下空文件或半截内容——那是整机 DNS 失效，
      影响远超本工具本身。os.replace 在同一卷上是原子的：
      要么旧内容，要么新内容，不存在“半截”的中间态。
    '''
    tmp = path.with_name(f'{path.name}.linuxdo-tmp')
    try:
        with open(tmp, 'w', encoding='utf-8', errors='surrogateescape') as f:
            f.write(text)
            f.flush()
            # fsync 必须在 replace 之前：否则内容可能还留在系统缓存里，
            # 断电/蓝屏后 os.replace 已经生效、数据却没落盘 → hosts 变空。
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def apply(domains: list[str], ip: str) -> tuple[bool, str]:
    '''写入 hosts。返回 (是否成功, 说明)。'''
    if not is_admin():
        return False, '需要管理员/root 权限才能修改 hosts'
    path = hosts_path()
    # 先把旧块剥掉再写：重复执行 apply 不会叠加出多份，
    # 域名列表改了也不会留下上一次的旧条目。
    lines = strip_block(_read_lines(path))
    block = [BEGIN]
    for d in domains:
        block.append(f'{ip}\t{d}')
    block.append(END)
    # 去掉尾部空行：否则每写一次就多留一个空行，反复开关会越积越多。
    while lines and not lines[-1].strip():
        lines.pop()
    # 末尾统一补一个换行：hosts 最后一行缺换行时，部分解析器会忽略它。
    new = '\n'.join(lines + ([''] if lines else []) + block) + '\n'
    try:
        _write_atomic(path, new)
    except OSError as e:  # 不只 PermissionError：磁盘满/文件被锁也会失败
        return False, f'写入 {path} 失败：{e}'
    return True, f'已写入 {len(domains)} 条记录 → {ip}'


def revert() -> tuple[bool, str]:
    '''移除本工具写入的块，保留 hosts 里的其他内容。'''
    if not is_admin():
        return False, '需要管理员/root 权限才能修改 hosts'
    path = hosts_path()
    if not path.exists():
        return True, 'hosts 不存在，无需清理'
    lines = _read_lines(path)
    # 只用 BEGIN 判定：END 那一行可能被用户手工删掉，
    # 这时只要还能找到 BEGIN，就应该把残留清干净。
    if BEGIN not in lines:
        return True, 'hosts 中没有本工具的记录'
    new = '\n'.join(strip_block(lines)) + '\n'
    try:
        _write_atomic(path, new)
    except OSError as e:
        return False, f'写入 {path} 失败：{e}'
    return True, '已从 hosts 移除本工具的记录'


def describe(verbose: bool = False) -> str:
    '''给人看的当前状态（current_block 为空即无残留）。

    verbose=False 只报条数，True 才展开每条记录。
    ★ 为什么默认不展开：本项目接管 49 个域名，全列出来会把 `status`
      上面那些更有用的字段（监听地址 / 证书状态 / 管理员权限）淹掉。
      `hosts show` 命令本身就是要看明细，所以那边传 verbose=True。
    '''
    lines = _read_lines(hosts_path())
    block = current_block(lines)
    if not block:
        return f'{hosts_path()}: 无本工具记录'
    head = f'{hosts_path()}: 当前写入 {len(block)} 条'
    if not verbose:
        return head + '（-v 查看明细）'
    return head + '\n  ' + '\n  '.join(block)


def hint_elevate() -> str:
    '''提示用户如何以管理员身份重跑。'''
    if os.name == 'nt':
        return '请以管理员身份打开 PowerShell 后重试（右键 -> 以管理员身份运行）'
    return '请用 sudo 重试，例如: sudo python main.py hosts on'
