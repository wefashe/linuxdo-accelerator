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
import sys
import threading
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


def _open_browser(url: str) -> None:
    '''用**系统默认浏览器**打开页面。

    为什么用 os.startfile 而不是指定 chrome.exe / msedge.exe：
    用户装了什么浏览器、把哪个设成了默认，就应该用哪个。
    硬编码任何一个都会把不用它的用户当成空气。

    Windows 上 os.startfile 走 ShellExecute，跟双击一个 .url 文件等价，
    会交给默认浏览器处理。它不存在于非 Windows 平台，所以有降级路径。
    '''
    try:
        os.startfile(url)  # type: ignore[attr-defined]  # 仅 Windows 有
        # 不用 INFO 告诉用户“我帮你开了浏览器”—— 浏览器已经弹到他眼前了，
        # 再在控制台说一句只是冗余。真要查用日志文件里的 DEBUG。
        log.debug('已用默认浏览器打开 %s', url)
        return
    except (OSError, AttributeError) as e:
        log.debug('os.startfile 不可用（%s），改用 webbrowser 模块', e)

    # 降级：webbrowser 在 Windows 上也会调 ShellExecute
    try:
        import webbrowser

        if webbrowser.open(url):
            log.debug('已用默认浏览器打开 %s', url)
            return
    except Exception as e:  # noqa: BLE001  # 打开浏览器失败不该影响代理运行
        log.debug('webbrowser 打开失败: %s', e)

    # 只有真的打不开时才值得占用控制台一行：让用户知道需要自己手点
    log.warning('无法自动打开浏览器，请手动访问 %s', url)


def _tail_and_wait(cfg: config.Config) -> int:
    '''开发场景提权后：父进程实时把子进程日志显示到当前终端。

    背景：提权必须用 ShellExecuteW(runas) 拉起**新进程**，新进程的
    stdout 回不到当前终端（进程隔离），它只能把日志写文件。
    父进程在这里盯日志文件，把新增内容打印出来，模拟“前台运行”。

    Ctrl+C 时通知子进程停止（走控制端口），父进程自己退出。
    '''
    log_path = config.log_dir() / 'accelerator.log'
    log.info('已提权启动，正在显示后台日志（按 Ctrl+C 停止）…')

    f = None
    started_at = time.time()
    ever_alive = False
    last_alive = time.time()
    try:
        while True:
            # 子进程退出判定，分两种情况：
            #   ① 曾经就绪过 → 之后控制端口连续不可达 2 秒就算退出。
            #      控制端口是本地回环连接，没有网络抖动，连不上基本就是
            #      进程已退出（或正在退出），给 2 秒绰绰有余。
            #      刚启动那几秒控制端口还没就绪，不能误判。
            #   ② 从未就绪 → 启动失败（如端口被占），30 秒后放弃等待。
            #
            # ★ 这段必须放在循环最前，不能只在 readline 分支里：
            #   否则日志文件一直打不开时，open 失败的 continue 会跳过这里，
            #   父进程就永远退不出去。
            if instance.is_running(cfg):
                ever_alive = True
                last_alive = time.time()
            elif ever_alive and time.time() - last_alive > 2:
                break
            elif not ever_alive and time.time() - started_at > 30:
                break

            # 日志文件可能还没出现（子进程刚启动），等它被创建
            if f is None:
                try:
                    f = open(log_path, encoding='utf-8', errors='replace')
                    f.seek(0, 2)  # 只读新内容，旧日志不重复回放
                except OSError:
                    f = None
                    time.sleep(0.2)
                    continue

            line = f.readline()
            if line:
                # 直接写 stdout，不走 logging：否则又会写回日志文件形成循环
                sys.stdout.write(line)
                sys.stdout.flush()
            else:
                # 处理 RotatingFileHandler 的轮转：文件被改名后，旧句柄
                # 指向已归档文件，读不到新内容，需要重新打开。
                try:
                    if f.tell() > os.path.getsize(log_path):
                        f.close()
                        f = None
                        continue
                except OSError:
                    try:
                        f.close()
                    except OSError:
                        pass
                    f = None
                    continue
                time.sleep(0.2)
    except KeyboardInterrupt:
        log.info('正在停止后台加速…')
        instance.send_stop(cfg)
        return 130
    finally:
        if f is not None:
            try:
                f.close()
            except OSError:
                pass
    return 0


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
        # 窗口右上角就有叉、按 Ctrl+C 也能停，这些用户自己会试出来。
        # 而且 “hosts” 是技术细节，弹出消息里早就不提了，日志也一并降下去。
        log.debug('关闭本窗口或按 Ctrl+C 即可停止，并自动还原 hosts')
        # ★ 放后台线程：on_ready 是主线程在 accept 循环之前调的，
        # os.startfile 偶尔会被安全软件 hook 扫描、或首次打开 https 时
        # 弹「选择应用」对话框，一阻塞就把 accept 拖住了。
        # 浏览器晚开一两秒无所谓，但代理不能因此不接新连接。
        threading.Thread(
            target=_open_browser,
            args=('https://linux.do',),
            name='open-browser',
            daemon=True,
        ).start()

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
        if notice.has_output():
            # ★ 开发场景（终端 / VS Code / IDE）：提权，但不让子进程开黑窗。
            # 提权用 ShellExecuteW(runas) 拉起新进程，新进程 stdout 不连当前
            # 终端，若让它 AllocConsole 就会弹一个黑窗（用户抱怨过的现象）。
            # 所以给子进程传 --quiet：它只写日志文件、不开窗，父进程在这里
            # tail 日志文件把内容显示到当前终端，体验上等价于“前台运行”。
            if not elevate.relaunch_as_admin(['--quiet']):
                notice.error('开启加速需要管理员权限（安装根证书 + 修改系统设置）。\n\n已取消。')
                return 1
            return _tail_and_wait(cfg)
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
