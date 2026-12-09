'''命令行入口。

双击（无参数）就是开关；子命令保留给排查和维护：
  fetch     直接用 ECH 抓一个 URL（验证隧道是否通）
  resolve   诊断某域名的 DoH / HTTPS RR / ECH 配置
  ech       查看/清空 ECH 缓存
  ca        生成根 CA 并打印证书路径与指纹
  hosts     写入或移除 hosts 接管
  start     启动本地终结代理（前台）
  status    查看当前配置与状态
'''

from __future__ import annotations

import argparse
import logging
import os
import platform
import sys
from pathlib import Path
from typing import NoReturn
from urllib.parse import urlsplit

import ca
import config
import doh
import ech
import hosts
import notice
import transport

log = logging.getLogger(__name__)


def setup_logging(verbose: bool) -> None:
    '''日志双写：控制台给人看，文件给排错看。'''
    config.set_verbose(verbose)
    config.configure_logging(verbose, console_stream=sys.stderr)


def _cfg() -> config.Config:
    '''取配置。包一层是为了所有子命令都走同一入口（以后换配置源只改这里）。'''
    return config.load_config()


def _provider(cfg: config.Config) -> config.EchProvider:
    '''取 ECH 提供者（带缓存）。同理：子命令不必关心它怎么构造。'''
    return config.EchProvider(cfg)


def cmd_fetch(a: argparse.Namespace) -> int:
    '''直接用 ECH 抓一个 URL（诊断用：不经浏览器，验证链路是否通）。'''
    cfg = _cfg()
    prov = _provider(cfg)
    url = a.url
    # 容许只写域名：`fetch linux.do` 不用打 https://
    if '://' not in url:
        url = 'https://' + url
    parts = urlsplit(url)
    if parts.scheme != 'https':
        print('仅支持 https', file=sys.stderr)
        return 2
    host = parts.hostname or ''
    if not host:
        print(f'无法从 URL 解析主机名: {a.url}', file=sys.stderr)
        return 2
    path = parts.path or '/'
    if parts.query:
        path += '?' + parts.query
    raw, src = prov.get(host)
    log.info('ECH 来源：%s', src)
    resp, ip, accepted = transport.request(host, path, cfg, raw)
    log.info('IP=%s ECH=%s 状态=%d %s', ip, '是' if accepted else '否', resp.status, resp.reason)
    if a.save:
        Path(a.save).write_bytes(resp.body)
        log.info('已保存 %d 字节 -> %s', len(resp.body), a.save)
    print(resp.body[: a.preview].decode('utf-8', 'replace'))
    # 退出码给脚本用：0 = 2xx/3xx，1 = 4xx/5xx
    return 0 if resp.status < 400 else 1


def cmd_resolve(a: argparse.Namespace) -> int:
    '''诊断 DNS：查 HTTPS 记录（TYPE 65）并打印其中的 ECHConfigList。'''
    cfg = _cfg()
    # help 承诺「不传则诊断全部接管域名」；49 个域名串行查询会比较慢，先提示。
    targets = a.domains or cfg.proxy_domains
    if not a.domains:
        print(
            f'未指定域名，诊断全部 {len(targets)} 个接管域名'
            '（串行查询，可能需要数十秒；可按 Ctrl+C 中断）'
        )
    for host in targets:
        print(f'== {host}')
        try:
            rec = doh.https_record(host, cfg.endpoints_for(host))
        except (RuntimeError, OSError, ValueError) as e:
            print(f'   HTTPS RR 查询失败: {e}')
            continue
        if not rec:
            print('   无 HTTPS (TYPE 65) 记录')
            continue
        print(f'   alpn={rec.alpn} ipv4={rec.ipv4hint} ipv6={len(rec.ipv6hint)} 个')
        if not rec.ech:
            print('   无 ech 参数')
            continue
        print(f'   ech={len(rec.ech)} 字节')
        for c in ech.parse_list(rec.ech):
            print(f'     {c.describe()}')
    return 0


def cmd_ech(a: argparse.Namespace) -> int:
    cfg = _cfg()
    if a.clear:
        # 缓存只在内存里（进程退出即失效），单次命令的进程没有可清的缓存
        print('缓存只在内存中（进程退出即失效），无需清理')
        return 0
    prov = _provider(cfg)
    for host in a.domains or cfg.proxy_domains:
        print(prov.describe(host))
    print('\n缓存: 仅内存（进程内有效，不落盘）')
    return 0


def cmd_ca(a: argparse.Namespace) -> int:
    '''生成/查看根 CA；--install 直接装进系统信任库（需管理员）。'''
    cert_dir = config.data_dir() / 'certs'
    cert_path, _ = ca.ensure_ca(cert_dir)
    # 指纹打出来是给用户手工核对的（防中间人事后调包），别当日志噪音删掉
    fp = ca.ca_fingerprint(cert_dir)
    print(f'根 CA 证书: {cert_path}')
    print(f'SHA-256 指纹: {fp}')
    print(f'已安装到系统信任库: {"是" if ca.is_ca_trusted(cert_dir) else "否"}')
    if a.install:
        if ca.install_ca(cert_dir):
            print('已安装，重启浏览器后生效。')
        else:
            print('安装失败，请以管理员身份运行。', file=sys.stderr)
            return 1
    elif not ca.is_ca_trusted(cert_dir):
        print('\n尚未信任，可执行 `ca --install`（需管理员）或手动导入。')
    return 0


def cmd_hosts(a: argparse.Namespace) -> int:
    '''hosts on/off/show：改系统 hosts 指向本代理（on/off 需管理员）。'''
    cfg = _cfg()
    if a.action == 'on':
        ok, msg = hosts.apply(cfg.proxy_domains, cfg.hosts_target)
        print(msg)
        # ★ 只在「权限不足」时建议提权：被占用/手工残留时提权解决不了，会误导用户反复 UAC。
        if not ok and '权限' in msg:
            print(hosts.hint_elevate())
        return 0 if ok else 1
    if a.action == 'off':
        ok, msg = hosts.revert()
        print(msg)
        if not ok and '权限' in msg:
            print(hosts.hint_elevate())
        return 0 if ok else 1
    # `hosts show` 本身就是要看明细列表，这里展开全部
    print(hosts.describe(verbose=True))
    return 0


def cmd_start(a: argparse.Namespace) -> int:
    import instance
    import proxy

    cfg = _cfg()
    if a.host:
        cfg.listen_host = a.host
    if a.port:
        cfg.listen_port = a.port
    prov = _provider(cfg)
    cert_dir = config.data_dir() / 'certs'
    # CLI 启动路径的里程碑（共 4 步：与双击路径的 7 步是两套，各自编号）
    config.milestone(1, 4, '环境',
                     listen=f'{cfg.listen_host}:{cfg.listen_port}',
                     verbose=config.is_verbose(), cert_dir=str(cert_dir))
    config.log_snapshot(cfg)
    log.info('提示：先执行 hosts on 并信任本地 CA，再用浏览器访问 https://linux.do')
    if not hosts.has_block():
        log.warning('hosts 尚未指向本代理，浏览器不会走这里')

    # 命令行启动同样遵守单实例：已有实例时自动接管（先停旧的再启动），
    # 这样换端口/改配置时不用先手动关掉旧的。
    if not instance.takeover(cfg):
        config.milestone(2, 4, '单实例锁', ok=False)
        log.error('已有另一个实例在跑且无法停止，请先在任务管理器里结束它')
        return 1
    config.milestone(2, 4, '单实例锁', ok=True)

    # ★ 必须建立控制通道。
    # 否则这个实例会变成一个“占了互斥体、却没人能停掉”的僵尸。
    # 命令行模式不改 hosts，所以退出时不需要还原 hosts；
    # cleanup_files 保留为幂等空实现（历史 control.token / control.port 已不落盘）。
    # ★ 这里必须显式调，不能靠 proxy.serve 的 finally：
    #   os._exit 会直接结束进程，跳过所有 finally。
    def _on_stop() -> None:
        instance.cleanup_files()
        os._exit(0)

    if instance.serve_control(cfg, _on_stop) is None:
        config.milestone(3, 4, '控制端口', ok=False)
        log.error('无法建立控制通道，已取消启动（否则会变成无法关闭的实例）')
        return 1
    config.milestone(3, 4, '控制端口', ok=True)

    def _on_ready(addr: str) -> None:
        config.milestone(4, 4, '监听就绪', addr=addr)
        log.info('已就绪')

    try:
        proxy.serve(cfg, prov, cert_dir, on_ready=_on_ready)
    except (OSError, RuntimeError) as e:
        winerr = getattr(e, 'winerror', None)
        if winerr == 10013 or getattr(e, 'errno', None) in (13, 98):
            log.error('无法绑定 %s:%s（端口被占用或无权限）', cfg.listen_host, cfg.listen_port)
            log.error('  常见占用者：Steam++ / Watt Toolkit（监听 0.0.0.0:443）')
            log.error('  处理：关闭其「系统加速」功能，或用 start --port 8443 先验证链路')
        else:
            # 异常类名与原错误只进日志；对终端用户给一个能立即执行的命令。
            log.debug('启动失败：%s: %s', type(e).__name__, e)
            log.error('启动失败，加 -v 参数重新运行可看到详细原因。')
        return 1
    return 0


def cmd_status(a: argparse.Namespace) -> int:
    cfg = _cfg()
    print('配置: 内置在代码中（不生成配置文件）')
    print(f'数据: {config.data_dir()}')
    print(f'DoH 端点: {", ".join(cfg.doh_endpoints)}')
    # ★ 按域名族分组显示：49 个域名一行塞不下，终端会折成 4 行很难扫读
    groups = config.domain_groups(cfg.proxy_domains)
    print(f'接管域名（{len(groups)} 族，{len(cfg.proxy_domains)} 个）:')
    for parent, members in groups:
        extra = f'  及 {len(members) - 1} 个子域' if len(members) > 1 else ''
        print(f'  {parent}{extra}')
    # 监听地址与 hosts 目标相同时不重复写一遍
    if cfg.hosts_target == cfg.listen_host:
        print(f'监听: {cfg.listen_host}:{cfg.listen_port}（域名也指向这里）')
    else:
        print(
            f'监听: {cfg.listen_host}:{cfg.listen_port}'
            f'（域名指向 {cfg.hosts_target}）'
        )
    print(f'上游证书校验: {"已开启" if cfg.verify_upstream else "已关闭"}')
    print(f'管理员权限: {"是" if hosts.is_admin() else "否"}')
    print(f'系统设置: {"已就绪" if ca.is_ca_trusted(config.data_dir() / "certs") else "未就绪"}')
    # 默认只报条数，-v 才展开明细（同 hosts.describe 的说明）
    print(hosts.describe(verbose=a.verbose))
    return 0


class _CNHelpFormatter(argparse.HelpFormatter):
    '''把 argparse 的两处英文/冗余输出换成中文/去掉。

    ① `usage: ` 前缀→「用法: 」（argparse 写死的）
    ② subparsers 的「占位行」：argparse 默认先输出一行只有
       {a,b,c} 的 metavar，再逐条列出各子命令的说明。
       那一行不含任何信息（usage 里已经列过），且看着像重复，
       这里直接跳过，只保留带说明的逐条列表。
    '''

    def add_usage(self, usage, actions, groups, prefix=None):
        if prefix is None:
            prefix = '用法: '
        super().add_usage(usage, actions, groups, prefix)

    def _format_action(self, action):
        if isinstance(action, argparse._SubParsersAction):
            return ''.join(
                self._format_action(sub) for sub in action._get_subactions()
            )
        return super()._format_action(action)


class _CNArgumentParser(argparse.ArgumentParser):
    '''把 argparse 自带的英文错误信息换成中文。

    argparse 只提供 error() 这个钩子，message 已经是拼好的英文串
    （argparse 库内写死），所以只能用替换表盖掉常见那几种。
    没匹配上的保留英文——总比报错时报不出来强。
    '''

    _TRANSLATIONS = (
        ('invalid choice: ', '不支持的选项: '),
        ('unrecognized arguments: ', '无法识别的参数: '),
        ('the following arguments are required: ', '缺少必填参数: '),
        ('expected one argument', '需要一个参数值'),
        ('not allowed with argument ', '不能与参数同时使用: '),
        ('argument ', '参数 '),
        ('choose from ', '可选: '),
        ('invalid int value: ', '不是合法整数: '),
        ('ambiguous option: ', '选项名不完整: '),
        ('ignored explicit argument', '多余的参数值'),
    )

    def error(self, message: str) -> NoReturn:
        for en, zh in self._TRANSLATIONS:
            message = message.replace(en, zh)
        self.print_usage(sys.stderr)
        self.exit(2, f'{self.prog}: 错误: {message}\n')


def build_parser() -> argparse.ArgumentParser:
    ap = _CNArgumentParser(
        prog='LinuxDo加速器',
        description='LinuxDo 本地加速器。不带参数运行即开启/关闭加速。',
        # ★ add_help=False + 手动加 -h：argparse 自带的帮助是英文
        #   （show this help message and exit），与全中文界面不一致。
        add_help=False,
        formatter_class=_CNHelpFormatter,
    )
    ap.add_argument('-h', '--help', action='help', help='显示本帮助并退出')
    # 两个 section 标题也是 argparse 硬编码的英文（positional arguments /
    # options），直接改私有属性——这两个名字从 Python 3.2 至今没变过。
    ap._positionals.title = '子命令'
    ap._optionals.title = '选项'
    ap.add_argument('-v', '--verbose', action='store_true', help='输出详细日志（排错用）')
    # --quiet 是内部参数（提权父进程给子进程传的），用 SUPPRESS 不让它出现在 help 里
    ap.add_argument('--quiet', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--stop', action='store_true', help='停止加速（等同于再次双击）')
    ap.add_argument('--status', action='store_true', help='查看当前状态（有控制台就打印，无则弹窗）')
    ap.add_argument('--uninstall', action='store_true', help='一键还原：停代理、撤 hosts、卸载根证书')
    # ★ metavar='子命令'（而不是空串）：空串会把错误信息里
    #   「argument 子命令: invalid choice」变成「argument : invalid choice」，
    #   参数名直接丢了。那个占位行由 _CNHelpFormatter._format_action 跳过，
    #   所以这里填一个可读的名字不会让 help 多出一行。
    sub = ap.add_subparsers(
        dest='cmd', metavar='子命令', parser_class=_CNArgumentParser,
    )

    def _sub(name: str, help_text: str) -> argparse.ArgumentParser:
        '''子命令 parser：同样中文化（formatter + 手动 -h + section 标题）。

        子命令的 help 是用户用得最多的地方（`main.py hosts --help`），
        默认那里全是英文：usage: / positional arguments: / options: /
        show this help message and exit。
        '''
        p = sub.add_parser(
            name, help=help_text, add_help=False,
            formatter_class=_CNHelpFormatter,
        )
        p.add_argument('-h', '--help', action='help', help='显示本帮助并退出')
        p._positionals.title = '参数'
        p._optionals.title = '选项'
        return p

    f = _sub('fetch', '抓一个 URL 验证链路（不改 hosts / 证书）')
    f.add_argument('url', help='要抓取的完整 URL（必须 https）')
    f.add_argument('--save', help='把响应体保存到这个路径')
    f.add_argument('--preview', type=int, default=1200, help='同时打印前 N 字节（默认 1200）')
    f.set_defaults(func=cmd_fetch)

    r = _sub('resolve', '诊断域名为什么不通（解析→加密→握手逐层查）')
    r.add_argument('domains', nargs='*', help='要诊断的域名（默认全部接管域名）')
    r.set_defaults(func=cmd_resolve)

    e = _sub('ech', '查看或清空加密配置（ECH）缓存')
    e.add_argument('domains', nargs='*', help='要查看的域名（默认全部接管域名）')
    e.add_argument('--clear', action='store_true', help='清空加密配置缓存')
    e.set_defaults(func=cmd_ech)

    c = _sub('ca', '生成根证书（浏览器信任它才能走本代理）')
    c.add_argument('--install', action='store_true', help='尝试直接导入系统信任库（需管理员）')
    c.set_defaults(func=cmd_ca)

    h = _sub('hosts', '写入/移除 hosts')
    h.add_argument(
        'action', choices=['on', 'off', 'show'],
        help='on=写入托管、off=移除、show=查看当前写入的记录',
    )
    h.set_defaults(func=cmd_hosts)

    s = _sub('start', '启动代理（不碰 hosts，适合调试）')
    s.add_argument('--host', help='覆盖监听地址（默认取配置）')
    s.add_argument('--port', type=int, help='覆盖监听端口（默认 443）')
    s.set_defaults(func=cmd_start)

    st = _sub('status', '查看状态')
    st.set_defaults(func=cmd_status)
    return ap


def _ensure_stdio() -> None:
    '''打包成窗口程序后 stdout/stderr 是 None，任何 print 都会抛异常。

    这里兜底到 devnull，避免「双击后什么也没发生就消失」——
    真正的反馈靠 notice 弹窗和日志文件。
    '''
    for name in ('stdout', 'stderr'):
        if getattr(sys, name) is None:
            try:
                setattr(sys, name, open(os.devnull, 'w', encoding='utf-8', errors='replace'))
            except OSError:
                # 连 devnull 都打不开的极端情况：宁愿没有流，也不要因此闪退
                pass


def _run() -> int:
    '''解析参数并分发。有子命令就跑子命令，否则走双击逻辑（开/关加速）。'''
    ap = build_parser()
    a = ap.parse_args()
    setup_logging(a.verbose)
    # 日志里没有版本就无法确认「跑的是哪一版」（只能用 pid / exe 时间猜）。
    log.info(
        '启动 v%s（%s，Python %s）',
        config.app_version(),
        'exe' if getattr(sys, 'frozen', False) else '源码',
        platform.python_version(),
    )

    # 清理上次被强杀遗留的 onefile 解压目录（每个约 35 MB）。
    # 放在日志配置之后：清理结果要能写进文件，也只在打包运行时生效。
    config.cleanup_stale_mei()

    # 静默子进程：由提权父进程拉起，日志只写文件，父进程负责 tail 展示。
    if a.quiet:
        notice.set_quiet()

    # ★ 唯一判断依据：有没有真实控制台（能否用文本展示）。
    #   有 → 所有 notice.* 只走 log（stdout/stderr 可读），不弹窗；
    #   无（双击 exe / 快捷方式 / pythonw）→ 弹窗是唯一反馈渠道。
    #   ★ 包括 --status：它内部也会自己判断（有控制台就多行打印）。
    if notice.has_console():
        notice.disable_popups()
        log.debug('有控制台：关闭弹窗，所有提示走 stdout/stderr')

    if a.cmd:
        # 各 cmd_* 函数都返回 int，这里只是显式转一下类型；
        # 不会抛 ValueError（只有 int('abc') 这种字符串才会）。
        return int(a.func(a))

    # 无子命令 = 双击模式
    import toggle

    cfg = config.load_config()
    if a.uninstall:
        return toggle.uninstall(cfg)
    if a.stop:
        return toggle.stop(cfg, need_admin=True)
    if a.status:
        return toggle.show_status(cfg)
    return toggle.toggle(cfg)


def main() -> int:
    _ensure_stdio()
    try:
        return _run()
    except KeyboardInterrupt:
        # 兵底：CPython 在某些位置（如 except 块内的 continue）抛出的
        # 异步 KeyboardInterrupt 会绕过内层 except——绝不能让它变成 traceback
        logging.getLogger('cli').info('收到 Ctrl+C，已退出')
        return 130
    finally:
        # 退出前把积压的控制台日志写完：写线程是 daemon 的，
        # 不 drain 的话最后几行（“正在停止…”）会在解释器退出时被丢掉。
        config.drain_console()


if __name__ == '__main__':
    raise SystemExit(main())
