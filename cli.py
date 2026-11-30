'''命令行入口。

子命令：
  fetch     直接用 ECH 抓一个 URL（验证隧道是否通）
  resolve   诊断某域名的 DoH / HTTPS RR / ECH 配置
  ech       查看/清空 ECH 缓存
  ca        生成根 CA 并打印证书路径与指纹
  hosts     写入或移除 hosts 接管
  start     启动本地终结代理
  status    查看当前配置与状态
'''

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import ca, config, doh, ech, hosts, transport


def setup_logging(verbose: bool) -> None:
    '''统一日志：默认 INFO 输出到 stderr（不污染 stdout 的响应体），-v 提升到 DEBUG。'''
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format='%(asctime)s %(levelname)-7s [%(name)s] %(message)s',
        datefmt='%H:%M:%S',
        stream=sys.stderr,
    )
    # h2/hpack 库的 DEBUG 日志极嘈杂（逐字节解码），抑制到 WARNING
    logging.getLogger('hpack').setLevel(logging.WARNING)
    logging.getLogger('h2').setLevel(logging.WARNING)


def _cfg() -> config.Config:
    return config.load_config()


def _provider(cfg: config.Config) -> config.EchProvider:
    return config.EchProvider(cfg)


def cmd_fetch(a: argparse.Namespace) -> int:
    cfg = _cfg()
    prov = _provider(cfg)
    url = a.url
    if '://' not in url:
        url = 'https://' + url
    scheme, _, rest = url.partition('://')
    if scheme != 'https':
        print('仅支持 https', file=sys.stderr)
        return 2
    hostport, _, path = rest.partition('/')
    host = hostport.split(':')[0]
    path = '/' + path if path else '/'
    raw, src = prov.get(host)
    print(f'ECH: {src}', file=sys.stderr)
    resp, ip, accepted = transport.request(host, path, cfg, raw)
    print(f'IP={ip} ECH_accepted={accepted} 状态={resp.status} {resp.reason}', file=sys.stderr)
    if a.save:
        Path(a.save).write_bytes(resp.body)
        print(f'已保存 {len(resp.body)} 字节 -> {a.save}', file=sys.stderr)
    print(resp.body[: a.preview].decode('utf-8', 'replace'))
    return 0 if resp.status < 400 else 1


def cmd_resolve(a: argparse.Namespace) -> int:
    cfg = _cfg()
    for host in a.domains:
        print(f'== {host}')
        try:
            rec = doh.https_record(host, cfg.doh_endpoints)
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
    cache = config.CACHE_PATH
    if a.clear:
        if cache.exists():
            cache.unlink()
            print(f'已清空缓存 {cache}')
        else:
            print('缓存文件不存在')
        return 0
    prov = _provider(cfg)
    for host in a.domains or cfg.proxy_domains:
        print(prov.describe(host))
    print(f'\n缓存文件: {cache}')
    return 0


def cmd_ca(a: argparse.Namespace) -> int:
    cert_dir = config.data_dir() / 'certs'
    cert_path, _ = ca.ensure_ca(cert_dir)
    fp = ca.ca_fingerprint(cert_dir)
    print(f'根 CA 证书: {cert_path}')
    print(f'SHA-256 指纹: {fp}')
    print('\n请把上面的 .crt 导入「受信任的根证书颁发机构」后重启浏览器。')
    if a.install:
        import subprocess

        if sys.platform == 'win32':
            subprocess.run(['certutil', '-addstore', '-f', 'Root', str(cert_path)], check=False)
        elif sys.platform == 'darwin':
            subprocess.run(
                ['security', 'add-trusted-cert', '-d', '-r', 'trustRoot', '-k',
                 str(Path.home() / 'Library/Keychains/login.keychain-db'), str(cert_path)],
                check=False,
            )
        else:
            print('请手动导入，例如: sudo cp {} /usr/local/share/ca-certificates/ && sudo update-ca-certificates'.format(cert_path))
    return 0


def cmd_hosts(a: argparse.Namespace) -> int:
    cfg = _cfg()
    if a.action == 'on':
        ok, msg = hosts.apply(cfg.proxy_domains, cfg.hosts_target)
        print(msg if ok else f'{msg}\n{hosts.hint_elevate()}')
        return 0 if ok else 1
    if a.action == 'off':
        ok, msg = hosts.revert()
        print(msg if ok else f'{msg}\n{hosts.hint_elevate()}')
        return 0 if ok else 1
    print(hosts.describe())
    return 0


def cmd_start(a: argparse.Namespace) -> int:
    import proxy

    cfg = _cfg()
    if a.host:
        cfg.listen_host = a.host
    if a.port:
        cfg.listen_port = a.port
    prov = _provider(cfg)
    cert_dir = config.data_dir() / 'certs'
    print('提示: 先执行 `hosts on` 并信任本地 CA，然后用浏览器访问 https://linux.do', file=sys.stderr)
    if not hosts.current_block(hosts._read_lines(hosts.hosts_path())):  # noqa: SLF001
        print('警告: hosts 尚未指向本代理，浏览器不会走这里', file=sys.stderr)
    try:
        proxy.serve(cfg, prov, cert_dir, on_ready=lambda addr: print(f'已就绪 -> {addr}', flush=True))
    except OSError as e:
        winerr = getattr(e, 'winerror', None)
        if winerr == 10013 or getattr(e, 'errno', None) in (13, 98):
            print(
                f'启动失败: 无法绑定 {cfg.listen_host}:{cfg.listen_port}（端口被占用或无权限）\n'
                '  排查: 其他加速器常占用 443（如 Steam++/Watt Toolkit 监听 0.0.0.0:443）。\n'
                '  处理: 关闭该加速器的系统加速功能，或以管理员身份运行，\n'
                '        或改用其他端口验证链路: start --port 8443',
                file=sys.stderr,
            )
        else:
            print(f'启动失败: {type(e).__name__}: {e}', file=sys.stderr)
        return 1
    return 0


def cmd_status(a: argparse.Namespace) -> int:
    cfg = _cfg()
    print(f'配置: {config.CONFIG_PATH}')
    print(f'数据: {config.data_dir()}')
    print(f'DoH 端点: {", ".join(cfg.doh_endpoints)}')
    print(f'接管域名: {", ".join(cfg.proxy_domains)}')
    print(f'监听: {cfg.listen_host}:{cfg.listen_port} (hosts -> {cfg.hosts_target})')
    print(f'上游证书校验: {cfg.verify_upstream}')
    print(f'管理员权限: {hosts.is_admin()}')
    print(hosts.describe())
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog='linux-test', description='linux.do 本地加速器（DoH 取 ECH + 本地终结代理）')
    ap.add_argument('-v', '--verbose', action='store_true', help='输出 DEBUG 级日志')
    sub = ap.add_subparsers(dest='cmd', required=True)

    f = sub.add_parser('fetch', help='直接用 ECH 抓取 URL')
    f.add_argument('url')
    f.add_argument('--save')
    f.add_argument('--preview', type=int, default=1200)
    f.set_defaults(func=cmd_fetch)

    r = sub.add_parser('resolve', help='诊断 DoH / HTTPS RR / ECH')
    r.add_argument('domains', nargs='*')
    r.set_defaults(func=cmd_resolve)

    e = sub.add_parser('ech', help='查看或清空 ECH 缓存')
    e.add_argument('domains', nargs='*')
    e.add_argument('--clear', action='store_true')
    e.set_defaults(func=cmd_ech)

    c = sub.add_parser('ca', help='生成根 CA')
    c.add_argument('--install', action='store_true', help='尝试直接导入系统信任库')
    c.set_defaults(func=cmd_ca)

    h = sub.add_parser('hosts', help='写入/移除 hosts')
    h.add_argument('action', choices=['on', 'off', 'show'])
    h.set_defaults(func=cmd_hosts)

    s = sub.add_parser('start', help='启动本地终结代理')
    s.add_argument('--host', help='覆盖监听地址（默认取配置）')
    s.add_argument('--port', type=int, help='覆盖监听端口（默认 443）')
    s.set_defaults(func=cmd_start)

    st = sub.add_parser('status', help='查看状态')
    st.set_defaults(func=cmd_status)
    return ap


def main() -> int:
    ap = build_parser()
    a = ap.parse_args()
    setup_logging(a.verbose)
    return int(a.func(a))


if __name__ == '__main__':
    raise SystemExit(main())
