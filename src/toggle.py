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
        # ★ 控制台只说「哪一步失败」；底层路径 / WinError 只进文件
        log.error('恢复网络设置失败')
        log.debug('恢复网络设置失败详情：%s', msg)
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
        log.debug('[browser] os.startfile 不可用（%s），改用 webbrowser 模块', e)

    # 降级：webbrowser 在 Windows 上也会调 ShellExecute
    try:
        import webbrowser

        if webbrowser.open(url):
            log.debug('已用默认浏览器打开 %s', url)
            return
    except Exception as e:  # noqa: BLE001  # 打开浏览器失败不该影响代理运行
        log.debug('[browser] webbrowser 打开失败: %s', e)

    # 只有真的打不开时才值得占用控制台一行：让用户知道需要自己手点
    log.warning('无法自动打开浏览器，请手动访问 %s', url)


def _tail_and_wait(cfg: config.Config, start_offset: int = 0) -> int:
    '''开发场景提权后：父进程实时把子进程日志显示到当前终端。

    背景：提权必须用 ShellExecuteW(runas) 拉起**新进程**，新进程的
    stdout 回不到当前终端（进程隔离），它只能把日志写文件。
    父进程在这里盯日志文件，把新增内容原样打印出来，模拟“前台运行”。

    ★ 这里**不做任何格式改写**：开发模式下用户要的就是完整详细日志
      （带时间戳、级别、模块行号、线程名），方便排查问题。
      与之配套，父进程自己的日志也要切到相同格式
      （config.configure_logging(detailed_console=True)，在 toggle 里调用），
      否则同一屏里会混着详细和简短两种风格。
      双击 exe 那条路径不走这里，它用简短格式给普通用户看。

    start_offset：调用方在提权**之前**记下的日志文件字节数。
    从该位置往后读，既跳过上一次运行留下的旧日志，
    又不会像 seek(0, 2) 那样把子进程启动阶段的记录一并跳过。

    Ctrl+C 时通知子进程停止（走控制端口），父进程自己退出。
    '''
    log_path = config.log_dir() / 'accelerator.log'

    def write_out(text: str) -> bool:
        '''写控制台。返回 False 表示终端已关闭，调用方应静默收尾。'''
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
            return True
        except (ValueError, OSError):
            # VS Code 终端被关掉、管道断了——这不是错误，安静退出即可
            return False

    def detail_line(level: str, module: str, msg: str) -> str:
        '''按日志文件的格式拼一行，供父进程直接写终端。

        为什么不直接用 log.xxx：
          log 会把同一条写进日志文件，而我们都正在 tail 那个文件，
          用户会看到同一句出现两次。
        行号留空占位（父进程这里没有有意义的行号），pid 用当前进程的，
        其余字段与文件格式一致。
        '''
        now = time.time()
        stamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))
        # float → int 是直接截断，不会抛 ValueError（只有 int('abc') 才会）。
        ms = int((now % 1) * 1000)
        return f'{stamp}.{ms:03d} {level:<7} pid={os.getpid()} [{module}] (MainThread) {msg}\n'

    if not write_out(detail_line('INFO', 'toggle', '已提权启动，正在显示后台日志（按 Ctrl+C 停止）…')):
        # 终端都没了，没有 tail 的意义；顺手停掉子进程，别留孤儿
        instance.send_stop(cfg)
        return 0

    f = None
    # 用 bytes 累积：文本模式下 f.tell() 返回的是解码器内部位置，
    # 不保证等于字节偏移，拿它和 os.path.getsize() 比较可能误判轮转；
    # 而且按 \n 切分时如果多字节字符正好跨在缓冲边界上，解码会破损。
    # 二进制读 + 只按 b'\n' 切分，两个问题都没有。
    pending = b''
    started_at = time.time()
    ever_alive = False
    last_alive = started_at
    last_probe = 0.0
    PROBE_INTERVAL = 1.0  # 存活探测间隔（秒）

    try:
        while True:
            now = time.time()

            # ── 子进程存活判定（每 1 秒最多探测一次）──
            # ★ is_running 带 1s 握手超时，实际间隔约 1~3s；
            #   必须降频：探测要建一条 TCP 连接，而读循环在日志刷屏时
            #   一秒能转几千圈，每圈都探一次会把控制端口和 CPU 一起拖垮。
            if now - last_probe >= PROBE_INTERVAL:
                last_probe = now
                if instance.is_running(cfg):
                    ever_alive = True
                    last_alive = now
                elif ever_alive and now - last_alive > 2:
                    break   # 就绪过又连续 2 秒连不上 → 已退出
                elif not ever_alive and now - started_at > 30:
                    break   # 从未就绪 → 启动失败（如端口被占），不再等

            # ── 打开日志文件 ──
            if f is None:
                try:
                    f = open(log_path, 'rb')
                    size = os.path.getsize(log_path)
                    # start_offset 超过当前大小 → 说明日志轮转过，从头读新文件
                    pos = start_offset if start_offset <= size else 0
                    f.seek(pos)
                    start_offset = pos
                except OSError:
                    f = None
                    time.sleep(0.2)
                    continue

            # ── 把当前可读的内容一次读干净 ──
            drained = False
            while True:
                chunk = f.readline()
                if not chunk:
                    break
                drained = True
                pending += chunk
                # ★ 只输出完整的行：日志是块缓冲写盘，可能读到半行，
                #   直接输出会把一行劈成两截显示在屏幕上。
                while b'\n' in pending:
                    raw, pending = pending.split(b'\n', 1)
                    if not write_out(raw.decode('utf-8', 'replace') + '\n'):
                        # 终端已关闭：顺手把子进程停掉，别留一个
                        # 占着 443 和 hosts、用户却以为已经关掉的实例
                        instance.send_stop(cfg)
                        return 0
                if len(pending) > 1_000_000:   # 异常超长行保护
                    pending = b''

            # ── 日志轮转检测：句柄位置超过文件大小说明被换掉了 ──
            try:
                # 二进制模式，tell() 就是字节偏移，可与文件大小直接比较
                if f.tell() > os.path.getsize(log_path):
                    f.close()
                    f = None
                    pending = b''
                    continue
            except OSError:
                try:
                    f.close()
                except OSError:
                    pass
                f = None
                pending = b''
                continue

            if not drained:
                time.sleep(0.1)

    except KeyboardInterrupt:
        write_out(detail_line('INFO', 'toggle', '正在停止后台加速…'))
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
    # 里程碑：每个关键节点一条 DEBUG，失败也记（ok=False），
    # 日志里 grep「启动里程碑」就能看出卡在第几步。
    config.milestone(1, 7, '环境',
                     listen=f'{cfg.listen_host}:{cfg.listen_port}',
                     verbose=config.is_verbose(), cert_dir=str(cert_dir))
    config.log_snapshot(cfg)

    # 到这里已经是管理员进程了，才创建控制台——避免提权前后各闪一个窗口
    stream = notice.ensure_console()
    log.debug('[start] ensure_console -> 控制台流=%s（False 表示日志只落文件）', stream is not None)
    config.milestone(2, 7, '控制台', user_visible=stream is not None)
    if stream is not None:
        config.configure_logging(config.is_verbose(), console_stream=stream)
        notice.banner(stream, config.app_version())

    # ★ 抢单实例锁。必须在动 hosts / 证书之前 ——
    # 否则两个实例都会去改 hosts，最后互相对不清。
    if not instance.takeover(cfg):
        config.milestone(3, 7, '单实例锁', ok=False)
        notice.error(
            '已有另一个「LinuxDo加速器」在运行，并且无法让它退出。\n\n'
            '请在任务管理器中结束它，或稍后重试。'
        )
        return 1
    config.milestone(3, 7, '单实例锁', ok=True)

    if not ca.install_ca(cert_dir):
        config.milestone(4, 7, '根证书', ok=False)
        notice.error('系统设置未完成。\n\n请确认已允许管理员权限后重试。')
        return 1
    config.milestone(4, 7, '根证书', ok=True)

    ok, msg = hosts.apply(cfg.proxy_domains, cfg.hosts_target)
    if not ok:
        # msg 是底层原因（权限 / 被占用 / 残留），按原因换成用户能操作的提示。
        config.milestone(5, 7, 'hosts', ok=False,
                         domains=len(cfg.proxy_domains), reason=msg)
        log.debug('[start] 接管域名失败：%s', msg)
        if '权限' in msg:
            notice.error('无法完成设置，请以管理员身份运行后重试。')
        else:
            notice.error('无法写入 hosts 文件。\n\n请关闭安全软件或占用 hosts 的编辑器后重试。')
        return 1
    config.milestone(5, 7, 'hosts', ok=True,
                     domains=len(cfg.proxy_domains), target=cfg.hosts_target)
    # msg 里带内网 IP（如 127.211.73.84），对用户没意义，只说接了多少域名
    log.info('已接管 %d 个域名', len(cfg.proxy_domains))

    provider = config.EchProvider(cfg)

    def on_stop() -> None:
        # 注意：_cleanup() 不带参数。以前这里写过 args=(cfg,)，
        # 而 _cleanup 后来改成了无参，导致线程一启动就抛 TypeError，
        # 清理被跳过，hosts 残留——旧实例被停掉后新实例就变成“关闭加速”。
        try:
            _cleanup()
        except Exception as e:  # noqa: BLE001
            log.debug('[start] 停止时清理失败：%s', e, exc_info=True)
        os._exit(0)

    ctrl = instance.serve_control(cfg, on_stop)
    if ctrl is None:
        config.milestone(6, 7, '控制端口', ok=False)
        # ★ 第 5 步已经改过 hosts：必须回滚，否则域名指向本机、443 却没监听。
        _cleanup()
        # 没有控制通道就无法被“下次双击”停掉，会变成一个只能靠任务管理器
        # 结束的僵尸实例——宁可本次不启动。
        notice.error(
            '内部通信初始化失败，已取消启动。\n\n'
            '否则程序将无法正常关闭。'
        )
        return 1
    config.milestone(6, 7, '控制端口', ok=True)
    # 关闭控制台窗口 / Ctrl+C 由 proxy.serve 统一注册的系统事件处理，
    # 它会打断 accept 让主线程走到下面的 finally
    def _ready(addr: str) -> None:
        # 第 7 步是整条链的终点：监听已绑定、可以对外服务了
        config.milestone(7, 7, '监听就绪', addr=addr, browser='已发起（后台线程）')
        log.info('已就绪，现在可以访问 https://linux.do')
        # 窗口右上角就有叉、按 Ctrl+C 也能停，这些用户自己会试出来。
        # 而且 “hosts” 是技术细节，弹出消息里早就不提了，日志也一并降下去。
        log.debug('[start] 关闭本窗口或按 Ctrl+C 即可停止，并自动还原 hosts')

        def _open_when_ready() -> None:
            '''等默认首页预热完再开浏览器。

            ★ 为什么必须等：预热和首屏会抢同一批 DoH / TLS 资源。
              不等的话，浏览器一打开就开始冷启动（自己解析 + 选 IP + 握手），
              预热的成果全被白白浪费。等它建好会话，首屏直接命中。
            ★ 为什么要带超时：预热可能因网络故障全失败，不能把用户
              永远卡在“已就绪但没反应”的状态。超时也照样打开浏览器。
            '''
            ok = proxy.wait_home_warmed(timeout=5.0)
            log.debug(
                '[start] 默认首页预热%s，%s浏览器',
                '完成' if ok else '超时（首屏会自己建会话）',
                '打开' if ok else '仍然打开',
            )
            _open_browser('https://linux.do')

        # ★ 放后台线程：on_ready 是主线程在 accept 循环之前调的，
        # os.startfile 偶尔会被安全软件 hook 扫描、或首次打开 https 时
        # 弹「选择应用」对话框，一阻塞就把 accept 拖住了。
        # 浏览器晚开一两秒无所谓，但代理不能因此不接新连接。
        threading.Thread(
            target=_open_when_ready,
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
            # 异常类名/原始错误只进日志；弹窗只给用户可操作的下一步。
            # 不提“日志文件”：普通用户不知道它在哪，也不会去看。
            log.debug('代理启动失败：%s: %s', type(e).__name__, e)
            notice.error('启动失败，请重新运行一次。\n\n若反复失败，可重启电脑后再试。')
        return 1
    finally:
        _cleanup()
    return 0


def stop(cfg: config.Config, need_admin: bool = False, quiet: bool = False) -> int:
    '''关闭加速：通知常驻进程还原，必要时自己兜底还原。

    quiet=True 供 uninstall 使用：那个流程会自己汇报结果，不需要中间提示。
    '''
    stopped = False
    running = instance.is_running(cfg)
    config.milestone(1, 3, '停止：通知实例', running=running)
    if running:
        stopped = instance.send_stop(cfg)
        # 等常驻进程真正退出（它会自己还原 hosts）。
        # ★ 用时间预算而不是固定次数：is_running() 带 1s 握手超时，
        #   固定 50 次最多会拖成 50s；这里保证最多等 5 秒。
        deadline = time.time() + 5.0
        alive = True
        while time.time() < deadline:
            alive = instance.is_running(cfg)
            if not alive:
                break
            time.sleep(0.1)
    else:
        alive = False
    config.milestone(2, 3, '停止：等实例退出', stopped=stopped, alive=alive)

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
            # ★ 同 _cleanup：控制台不暴露路径 / WinError
            log.error('恢复网络设置失败')
            log.debug('恢复网络设置失败详情：%s', msg)
            # ★ 按失败原因给不同提示：hosts 被手工改坏时再提权也没用，
            #   否则用户会反复 UAC 而问题依旧。
            if '手工检查' in msg:
                notice.error('hosts 里有无法自动清理的残留标记，请手工检查 hosts 文件。')
            else:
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

    config.milestone(3, 3, '停止：完成', hosts_block=hosts.has_block())
    if not quiet:
        notice.info('加速已关闭\n\n网络设置已恢复，浏览恢复正常。' if stopped else '加速已关闭。')
    return 0


def uninstall(cfg: config.Config) -> int:
    '''一键还原：停代理 + 撤 hosts + 卸载根证书。'''
    # 撤 hosts 和删证书都需要管理员，否则会默默失败、用户以为已还原
    if not elevate.is_admin():
        if not elevate.relaunch_as_admin(['--uninstall']):
            notice.error('一键还原需要管理员权限（会修改系统设置）。\n\n已取消。')
            return 1
        return 0  # 已提权重启，本进程退出

    # 这里不检查 stop() 的返回值：即使代理没停干净，
    # 该删的证书也必须先删（否则用户要求“卸载”了，证书却还在信任库里）。
    stop(cfg, quiet=True)
    cert_dir = config.data_dir() / 'certs'
    ok = ca.uninstall_ca(cert_dir)
    if ok:
        notice.info('已彻底还原\n\n程序已停止，系统设置已恢复。')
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
    is_admin = elevate.is_admin()
    is_dev = notice.is_dev_run()
    log.debug(
        '[toggle] 状态检测：实例运行中=%s hosts 有残留=%s 是否管理员=%s 是否开发场景=%s',
        running, dirty, is_admin, is_dev,
    )

    if running:
        # ★ 已有实例在跑：不再「关闭」它。
        #   把已经在跑的那个窗口提到前台，然后本进程退出。
        #   关闭请用 --stop 或直接关那个窗口。
        # ★ 刻意不弹窗：用户的意图就是「切过去」，窗口已经到眼前了，
        #   再叠一个「加速已在运行」的对话框只是多余打扰（还会挡住刚置顶的
        #   那个窗口）。提示只写日志。
        log.debug('[toggle] 决策：已有实例在运行 → 置顶它并退出，不关闭')
        if instance.request_focus(cfg):
            log.info('加速器已在运行，已把它切换到前台')
        else:
            log.info(
                '加速器已在运行，但它没有可置顶的窗口'
                '（可能是 --quiet 子进程或 pythonw 启动）'
            )
        return 0

    if dirty:
        # ★ hosts 里有我们的块但没有实例在跑（上次被强杀）：清理残留。
        #   这时没有实例可置顶，清理是唯一合理的动作。
        log.debug('[toggle] 决策：hosts 有残留但无实例 → 清理残留')
        return stop(cfg, need_admin=True)

    if not is_admin:
        if is_dev:
            # ★ 开发 / 终端场景（源码运行，或 cmd 里跑 exe）：提权但不要让子进程开黑窗。
            # 提权用 ShellExecuteW(runas) 拉起的是**独立新进程**，它的输出
            # 回不到当前终端，若让它 AllocConsole 就会另弹一个黑窗。
            # 所以给子进程传 --quiet：只写日志文件、不开窗；父进程留在这里
            # tail 日志文件，把新增内容按控制台格式显示到当前终端。
            notice.disable_popups()  # 父进程 tail 展示，不弹窗抢焦点
            # ★ 开发模式下把控制台日志切成详细格式，与 tail 出来的文件日志一致。
            #   否则同一屏里父进程的「简短」与子进程的「详细」混在一起，很割裂。
            #   sys.stderr 在终端 / VS Code 里都是可用的；若为 None 就用 stdout。
            config.configure_logging(
                config.is_verbose(),
                console_stream=sys.stderr or sys.stdout,
                detailed_console=True,
                # ★ 本进程只负责 tail 子进程的日志，用「写完就关」的
                #   handler：与子进程共用 accelerator.log 时，若长期持有
                #   句柄，子进程轮转的 rename 会被占用而失败（logging
                #   随后静默丢弃写入）。见 config._FlushCloseFileHandler。
                file_logging=False,
            )

            # ★ 先记下当前日志大小，作为 tail 的起点。
            # 这样：
            #   - 上次运行留下的旧日志不会被重放
            #   - 子进程从启动开始写的内容（装证书 / 改 hosts / 监听）全部能看到
            # 若直接 seek(0, 2) 到末尾，子进程写得快时启动阶段就会整个丢失。
            log_path = config.log_dir() / 'accelerator.log'
            try:
                start_offset = log_path.stat().st_size
            except OSError:
                start_offset = 0

            log.debug('[toggle] 决策：终端（开发）场景 —— 子进程只写文件，由本窗口转发显示，offset=%s', start_offset)
            if not elevate.relaunch_as_admin(['--quiet']):
                log.debug('[toggle] 决策：用户取消了管理员授权（终端场景）')
                notice.error('开启加速需要管理员权限（会修改系统设置）。\n\n已取消。')
                return 1
            log.debug('[toggle] 决策：管理员子进程已启动，开始转发它的日志')
            return _tail_and_wait(cfg, start_offset)
        # 双击 exe：无控制台，让子进程自己 AllocConsole 开一个窗口，
        # 用户能看到进度，关闭窗口即停止并还原。
        log.debug('[toggle] 决策：双击启动 —— 交给提权后的子进程自己开日志窗口')
        if not elevate.relaunch_as_admin([]):
            log.debug('[toggle] 决策：用户取消了管理员授权（双击场景）')
            notice.error('开启加速需要管理员权限（会修改系统设置）。\n\n已取消。')
            return 1
        return 0  # 已提权重启，本进程退出
    log.debug('[toggle] 决策：已是管理员 —— 直接启动加速')
    return start(cfg)


def show_status(cfg: config.Config) -> int:
    '''展示状态：**有控制台就多行打印，无控制台才弹窗**。'''
    running = instance.is_running(cfg)
    dirty = hosts.has_block()
    trusted = ca.is_ca_trusted(config.data_dir() / 'certs')
    text = '\n'.join(
        [
            f'代理运行中：{"是" if running else "否"}',
            f'hosts 已接管：{"是" if dirty else "否"}',
            f'系统设置：{"已就绪" if trusted else "未就绪"}',
            f'监听地址：{cfg.listen_host}:{cfg.listen_port}',
            f'日志文件：{config.log_dir() / "accelerator.log"}',
        ]
    )
    # ★ 有控制台：直接 print 多行。不能用 notice.info——它内部用
    #   _one_line() 把多行压成一行，命令行上很难读。
    # ★ 无控制台（双击 / 快捷方式）：弹窗是唯一能看到内容的渠道。
    if notice.has_console():
        print(text)
    else:
        notice.info(text, 'linux.do 加速器 · 状态')
    return 0
