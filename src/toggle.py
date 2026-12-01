'''双击切换：第一次开启，第二次停止。

交互模型（控制台模式）：
- 双击 → 弹控制台窗口，实时显示日志，关闭窗口（或 Ctrl+C）即停止并还原
- 已有实例 / hosts 有残留 → 停止（还原 hosts → 退出）

停止动作交给常驻进程自己做，因为它已经是管理员，所以「关闭」不会
再弹一次 UAC；只有「开启」需要提权。
'''

from __future__ import annotations

import logging
import os
import time

import ca
import config
import elevate
import hosts
import instance
import notice
import proxy

log = logging.getLogger(__name__)

# ---------------------------------------------------------------- 开 / 关


def _cleanup() -> None:
    '''还原 hosts 并删除控制通道的临时文件。失败只记日志，不阻断退出。'''
    ok, msg = hosts.revert()
    if ok:
        log.info('已恢复原来的网络设置')
    else:
        # 失败时不能也打“已还原”——那种日志会把排错带入坑里
        log.error('恢复网络设置失败：%s', msg)
    instance.cleanup_files()


def start(cfg: config.Config) -> int:
    '''开启加速：建控制台 → 装证书 → 改 hosts → 起代理（阻塞）。'''
    cert_dir = config.data_dir() / 'certs'

    # 到这里已经是管理员进程了，才创建控制台——避免提权前后各闪一个窗口
    stream = notice.ensure_console()
    if stream is not None:
        config.configure_logging(config.is_verbose(), console_stream=stream)

    # ★ 抢单实例锁。必须在动 hosts / 证书之前 ——
    # 否则两个实例都会去改 hosts，最后互相对不清。
    if not instance.takeover(cfg):
        notice.error(
            '已有另一个「LinuxDo加速器」在运行，并且无法让它退出。\n\n'
            '请在任务管理器中结束它，或稍后重试。'
        )
        return 1

    if not ca.install_ca(cert_dir):
        notice.error('无法把根证书写入系统信任库。\n\n请确认已允许管理员权限后重试。')
        return 1

    ok, msg = hosts.apply(cfg.proxy_domains, cfg.hosts_target)
    if not ok:
        # msg 是底层原因（如“需要管理员权限”），对用户太术语，换成能操作的提示
        log.error('接管域名失败：%s', msg)
        notice.error('无法完成设置，请以管理员身份运行后重试。')
        return 1
    # msg 里带内网 IP（如 127.211.73.84），对用户没意义，只说接了几个站
    log.info('已接管 %d 个网站', len(cfg.proxy_domains))

    provider = config.EchProvider(cfg)

    def on_stop() -> None:
        # 注意：_cleanup() 不带参数。以前这里写过 args=(cfg,)，
        # 而 _cleanup 后来改成了无参，导致线程一启动就抛 TypeError，
        # 清理被跳过，hosts 残留——旧实例被停掉后新实例就变成“关闭加速”。
        try:
            _cleanup()
        except Exception as e:  # noqa: BLE001
            log.error('停止时清理失败：%s', e)
        os._exit(0)

    ctrl = instance.serve_control(cfg, on_stop)
    if ctrl is None:
        # 没有控制通道就无法被“下次双击”停掉，会变成一个只能靠任务管理器
        # 结束的僵尸实例——宁可本次不启动。
        notice.error(
            '内部通信初始化失败，已取消启动。\n\n'
            '否则程序将无法正常关闭。'
        )
        return 1
    # 关闭控制台窗口 / Ctrl+C 由 proxy.serve 统一注册的系统事件处理，
    # 它会打断 accept 让主线程走到下面的 finally
    def _ready(addr: str) -> None:
        log.info('已就绪，现在可以访问 https://linux.do')
        log.info('关闭本窗口或按 Ctrl+C 即可停止，并自动还原 hosts')

    try:
        # ★ on_close=_cleanup：必须传。
        # 点窗口 X 时系统会在 handler 返回后立即杀进程，主线程的
        # finally 来不及执行，不传的话 hosts 会残留。
        proxy.serve(cfg, provider, cert_dir, on_ready=_ready, on_close=_cleanup)
    except (OSError, ValueError) as e:
        winerr = getattr(e, 'winerror', None)
        if winerr == 10013 or getattr(e, 'errno', None) in (13, 98):
            notice.error(
                f'端口 {cfg.listen_port} 已被其他程序占用。\n\n'
                '常见占用者：Steam++ / Watt Toolkit 等加速器。\n'
                '请先关闭它们的「系统加速」功能后重试。'
            )
        else:
            # 异常类名/原始错误只进日志，弹窗给一句人能看懂的话
            log.error('代理启动失败：%s: %s', type(e).__name__, e)
            notice.error('启动失败。详细信息已写入日志文件。')
        return 1
    finally:
        _cleanup()
    return 0


def stop(cfg: config.Config, need_admin: bool = False, quiet: bool = False) -> int:
    '''关闭加速：通知常驻进程还原，必要时自己兜底还原。

    quiet=True 供 uninstall 使用：那个流程会自己汇报结果，不需要中间提示。
    '''
    stopped = False
    if instance.is_running(cfg):
        stopped = instance.send_stop(cfg)
        # 等常驻进程真正退出（它会自己还原 hosts）
        for _ in range(50):
            if not instance.is_running(cfg):
                break
            time.sleep(0.1)

    if hosts.has_block():
        # 常驻进程没能自己清理（崩溃残留），需要管理员权限兜底
        if need_admin and not elevate.is_admin():
            if not elevate.relaunch_as_admin(['--stop']):
                notice.error('需要管理员权限才能恢复网络设置。\n\n已取消。')
                return 1
            return 0  # 已提权重启，本进程退出
        ok, msg = hosts.revert()
        if ok:
            log.info('已恢复网络设置')
        else:
            log.error('恢复网络设置失败：%s', msg)
            notice.error('无法恢复网络设置，请以管理员身份运行后重试。')
            return 1
    instance.cleanup_files()

    # hosts 已还原，但实例还在跑：它仍占着 443，下次开启会报端口被占用。
    # 不提示的话用户会以为已经彻底关了。
    if instance.is_running(cfg) and not stopped:
        notice.warn(
            '设置已恢复，但后台程序仍在运行。\n\n'
            '请在任务管理器中结束本程序，\n否则下次开启时可能失败。'
        )
        return 1

    if not quiet:
        notice.info('加速已关闭\n\n网络设置已恢复，浏览恢复正常。' if stopped else '加速已关闭。')
    return 0


def uninstall(cfg: config.Config) -> int:
    '''一键还原：停代理 + 撤 hosts + 卸载根证书。'''
    # 撤 hosts 和删证书都需要管理员，否则会默默失败、用户以为已还原
    if not elevate.is_admin():
        if not elevate.relaunch_as_admin(['--uninstall']):
            notice.error('一键还原需要管理员权限（修改系统设置 + 删除根证书）。\n\n已取消。')
            return 1
        return 0  # 已提权重启，本进程退出

    stop(cfg, quiet=True)
    cert_dir = config.data_dir() / 'certs'
    ok = ca.uninstall_ca(cert_dir)
    if ok:
        notice.info('已彻底还原\n\n程序已停止、网络设置已恢复、根证书已移除。')
    else:
        notice.error(
        '根证书卸载失败，请手动从「受信任的根证书颁发机构」中删除 LinuxDo Accelerator Local CA。'
    )
    return 0 if ok else 1


def toggle(cfg: config.Config) -> int:
    '''双击入口：看当前状态，决定是开启还是停止。

    【为什么不保存一个“开关状态”变量？】
    因为状态文件可能和真实情况不一致：
      - 程序崩溃了，状态文件还写着“已开启”
      - 用户手动改了 hosts
      - 旧版本遗留的文件
    所以这里不信任任何记录，直接**观察真实环境**：
      - 控制端口能连上吗？→ 有实例在跑吗
      - hosts 里有我们的标记块吗？→ 上次是否没清理干净
    两者任一成立，就当“当前是开着的”，于是执行关闭（顺便清理残留）。

    这个设计的好处：哪怕上次是被任务管理器强杀的，
    用户再双击一次也能自动恢复干净，不需要任何额外操作。
    '''
    running = instance.is_running(cfg)
    dirty = hosts.has_block()
    log.debug('状态检测：实例运行中=%s hosts残留=%s', running, dirty)

    if running or dirty:
        return stop(cfg, need_admin=True)

    if not elevate.is_admin():
        if not elevate.relaunch_as_admin([]):
            notice.error('开启加速需要管理员权限（安装根证书 + 修改系统设置）。\n\n已取消。')
            return 1
        return 0  # 已提权重启，本进程退出
    return start(cfg)


def show_status(cfg: config.Config) -> int:
    '''用弹窗展示状态——窗口模式下用户看不到控制台输出。'''
    running = instance.is_running(cfg)
    dirty = hosts.has_block()
    trusted = ca.is_ca_trusted(config.data_dir() / 'certs')
    text = '\n'.join(
        [
            f'代理运行中：{"是" if running else "否"}',
            f'hosts 已接管：{"是" if dirty else "否"}',
            f'根证书已信任：{"是" if trusted else "否"}',
            f'监听地址：{cfg.listen_host}:{cfg.listen_port}',
            f'日志文件：{config.log_dir() / "accelerator.log"}',
        ]
    )
    notice.info(text, 'linux.do 加速器 · 状态')
    return 0
