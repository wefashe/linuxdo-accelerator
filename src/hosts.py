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

import logging
import os
import time
from pathlib import Path

import elevate

log = logging.getLogger(__name__)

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
    '''取出本工具写入的区块内容（不含标记行）。

    ★ 「完整块」语义：只有两个标记都存在且 BEGIN 在 END 之前才返回内容；
      只在一侧、或顺序被改乱的，返回空列表（交给 strip_block 清理）。
    '''
    if BEGIN not in lines or END not in lines:
        return []
    i, j = lines.index(BEGIN), lines.index(END)
    # 顺序颠倒说明文件被人手工改过：当“没有完整块”处理，不要按错位下标截取。
    return lines[i + 1 : j] if i < j else []


def has_block() -> bool:
    '''hosts 里是否有本工具的痕迹（任一标记存在即算）。

    ★ 与 `current_block()` 语义不同：这里只回答「有没有残留」。
      只删掉 END、或只剩 BEGIN 的情况也要返回 True，
      否则 toggle 会误判成「上次已清理干净」，残留条目继续把域名指向本机。
    '''
    try:
        lines = _read_lines(hosts_path())
    except OSError as e:
        # 读不到就无法判断痕迹：当作「没有」，但留日志；后续 apply/revert 会各自报读失败。
        log.warning('[hosts] 读取 hosts 失败：%s', e)
        return False
    return BEGIN in lines or END in lines


def strip_block(lines: list[str]) -> list[str]:
    '''删掉本工具的标记块（含两行标记），其余行原样保留。

    ★ 三种形态的处理（否则关闭后域名会继续指向本机）：
      ① 完整块：删 [BEGIN, END]；
      ② 乱序（END 在 BEGIN 前）：夹在两者之间的就是原接管条目，删 [END, BEGIN]；
      ③ 只剩 BEGIN：我们的块总是追加在文件末尾，它之后全是接管条目，直接截掉；
      ④ 只剩 END：无法区分它之前哪些行是我们的条目，**保留原样**（交给 revert 的
         写后复核报失败，提示手工检查），宁可不删也不误伤用户内容。
    '''
    has_begin = BEGIN in lines
    has_end = END in lines
    if has_begin and has_end:
        i, j = lines.index(BEGIN), lines.index(END)
        if i < j:
            return lines[:i] + lines[j + 1 :]
        log.warning('[hosts] 标记块顺序被手工改乱（END 在 BEGIN 前），按区间 [END, BEGIN] 清理')
        return lines[:j] + lines[i + 1 :]
    if has_begin:
        log.warning('[hosts] 标记块只剩 BEGIN，截掉其后的全部内容（块总是追加在文件末尾）')
        return lines[: lines.index(BEGIN)]
    if has_end:
        log.warning('[hosts] 标记块只剩 END，无法安全区分用户内容，保留原样待手工检查')
        return lines
    return lines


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
        # ★ os.replace 在 Windows 上偶发 WinError 5（hosts 被安全软件 / 编辑器
        #   瞬时持有）。实测 12/8 两次失败导致 hosts 残留近两小时；
        #   这种占用通常只持续几百毫秒，重试三次即可覆盖绝大多数情况。
        last: OSError | None = None
        for attempt in range(3):
            try:
                os.replace(tmp, path)
                last = None
                break
            except OSError as e:
                last = e
                if attempt < 2:
                    time.sleep(0.2)
        if last is not None:
            raise last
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
    try:
        lines = strip_block(_read_lines(path))
    except OSError as e:
        # 读失败（文件被锁/ACL 异常）：不能当成「无旧块」直接覆写，否则会丢用户内容。
        return False, f'读取 {path} 失败：{e}'
    # ★ 防御日志：手工改乱的 hosts 可能清不彻底，新块会与残留标记共存；
    #   不阻断启动（否则用户会彻底用不了），但要在日志里留下痕迹。
    if BEGIN in lines or END in lines:
        log.warning('[hosts] 清理后仍有残留标记（hosts 可能被手工改乱），本次写入会与之共存')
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
        return False, f'写入 {path} 失败：{e}（hosts 可能被安全软件或其他程序占用，请关闭后重试）'
    return True, f'已写入 {len(domains)} 条记录 → {ip}'


def revert() -> tuple[bool, str]:
    '''移除本工具写入的块，保留 hosts 里的其他内容。'''
    if not is_admin():
        return False, '需要管理员/root 权限才能修改 hosts'
    path = hosts_path()
    if not path.exists():
        return True, 'hosts 不存在，无需清理'
    try:
        lines = _read_lines(path)
    except OSError as e:
        return False, f'读取 {path} 失败：{e}'
    # ★ 任一标记存在都进入清理（不只 BEGIN）：只剩 END 时 `strip_block`
    #   会保留原样，由下面「无可清理内容」分支报失败，避免谎报「没有记录」。
    if BEGIN not in lines and END not in lines:
        return True, 'hosts 中没有本工具的记录'
    stripped = strip_block(lines)
    if stripped == lines:
        # 例如只剩 END：删标记会误伤用户内容，宁可不改文件、报失败让用户手工检查。
        log.warning('[hosts] 检测到无法安全清理的残留标记，未修改 %s', path)
        return False, f'{path} 里检测到残留标记但无法安全清理，请手工检查'
    new = '\n'.join(stripped) + '\n'
    try:
        _write_atomic(path, new)
    except OSError as e:
        return False, f'写入 {path} 失败：{e}（hosts 可能被安全软件或其他程序占用，请关闭后重试）'
    # ★ 写后复核：标记必须真的消失，否则不能报成功（避免“报告已还原、实际残留”）。
    if has_block():
        log.warning('[hosts] 已写回 %s，但仍检测到标记块，需手工检查', path)
        return False, f'已写入 {path}，但仍检测到标记块，请手工检查'
    return True, '已从 hosts 移除本工具的记录'


def describe(verbose: bool = False) -> str:
    '''给人看的当前状态（current_block 为空即无残留）。

    verbose=False 只报条数，True 才展开每条记录。
    ★ 为什么默认不展开：本项目接管 49 个域名，全列出来会把 `status`
      上面那些更有用的字段（监听地址 / 证书状态 / 管理员权限）淹掉。
      `hosts show` 命令本身就是要看明细，所以那边传 verbose=True。
    '''
    try:
        lines = _read_lines(hosts_path())
    except OSError as e:
        return f'{hosts_path()}: 读取失败（{e}）'
    block = current_block(lines)
    if not block:
        # ★ current_block 只认「完整块」：乱序/只剩一侧时它为空，
        #   但 has_block 仍为 True，这里必须如实报出来，不能显示“无记录”。
        if BEGIN in lines or END in lines:
            return f'{hosts_path()}: 检测到不完整或乱序的标记块（可用 revert 清理）'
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
