# LinuxDo 加速器

`linux.do` 本地加速器（Python 实现），思路对齐 [Linux.do-Accelerator](https://github.com/fjh1997/Linux.do-Accelerator)：

私有 DoH 取 ECH 配置 → 本地 CA 终结 TLS → 经 **ECH 加密的 ClientHello** 发往 Cloudflare。

## 为什么需要 ECH

`linux.do` 被运营商按 **SNI** 阻断：DPI 一旦看到 `SNI=linux.do` 就发 RST。

常见做法是「SNI 伪造 / 置空」，但 `linux.do` 在 Cloudflare 后面，CF 不接受伪 SNI。
可行解是 **ECH（Encrypted Client Hello, RFC 9849）**：把真实 SNI 放进**加密的内层**
ClientHello，外层只暴露一个无害的 `public_name`。

而 ECH 需要从 DNS 的 **HTTPS RR** 里取 `ECHConfigList`——运营商也会拦这个，
所以要用**私有 DoH** 去拿。

## 实测结论（本机）

| 项目 | 结果 |
| --- | --- |
| `linux.do` 的 HTTPS RR | 有 `ech` 参数，71 字节 |
| ECH `public_name` | `cloudflare-ech.com` |
| ECH 密钥是否共享 | `linux.do` 与 `jsdelivr.com` 的 ECHConfigList **逐字节相同** |
| ECH 握手 | ✅ TLSv1.3，外层 SNI=`cloudflare-ech.com`，证书 CN=`linux.do` |
| 裸 HTTP 抓取 | ❌ 403 `cf-mitigated: challenge`（Cloudflare JS 盾） |
| 本地代理转发 | ✅ 能拿到 CF 响应，盾交给真实浏览器 |

**关键点**：ECH 只解决「连接被 RST」。Cloudflare 的 JS 挑战必须在浏览器里执行 JS 才能过，
所以本工具做的是**本地终结代理**（浏览器以为自己直连 linux.do），而不是裸抓取脚本。

## 安装

```powershell
uv sync
```

## 用法（给最终用户）

打包后只有一个 `LinuxDo加速器.exe`：

| 操作 | 效果 |
| --- | --- |
| **双击** | 先无窗口运行，UAC 后在**一个**控制台窗口里开启加速（自动装证书 + 改 hosts + 起代理），就绪后**自动用系统默认浏览器打开 linux.do** |
| **关闭控制台窗口** | 停止并**自动还原 hosts**（与 Ctrl+C 等同） |
| **Ctrl+C** | 停止并自动还原 |
| **再次双击** | 若有实例在跑，通知它停止并还原；否则重新开启 |
| `LinuxDo加速器.exe --uninstall` | 一键还原：停代理、撤 hosts、卸载根证书 |
| `LinuxDo加速器.exe --status` | 弹窗查看当前状态 |

控制台窗口里会实时打印每个请求的结果，例如：

```
[proxy] → GET /  Host=linux.do  ECH=linux.do(缓存)
[proxy] ← 200 OK  IP=104.20.16.234 ECH接受=True 耗时=0.43s 响应=515070B
```

关于「关闭窗口」：点 X 时 Windows 不会执行程序的 `finally`，而是发
`CTRL_CLOSE_EVENT` 后强杀进程。程序显式捕获了该事件并先还原 hosts，
所以关窗不会把自己弄成断网。

唯一无法还原的情况是在**任务管理器里强制结束进程**——那种情况下再双击一次
或运行 `--uninstall` 即可清理。

### 打包

```powershell
# 一次性：把打包工具声明为开发依赖
# （不要用 uv tool install —— 那会把 pyinstaller 装到独立环境，
#   而 PyInstaller 是靠它自己所在 Python 的 import 能力去找依赖的，
#   独立环境里没有项目的 utls/h2/cryptography，打包会失败）
uv add --dev pyinstaller

# 打包
.venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --windowed `
    --paths src --icon assets/icon.ico --version-file version_info.txt `
    --name "LinuxDo加速器" --collect-all utls `
    --hidden-import toggle --hidden-import instance `
    --noupx --log-level WARN main.py
```

`--paths src` 是必需的：源码平铺在 `src/` 下（不是包），PyInstaller
默认只在入口文件所在目录找模块。

`--version-file` 让 exe 的「属性 → 详细信息」显示产品名，
否则那里是空白的，右键属性看不出这是什么东西。

`--noupx` 禁用 UPX 压缩。系统里若装了 UPX，PyInstaller 会默认用它压 exe，
而压过的 exe **极易被杀软误报**——这个工具是要发给别人的，不能被拦。

`--log-level WARN` 把打包输出从几百行降到几行；真出错时仍然会报。

用 `--windowed` 但**不是全程无窗口**：程序自己没有窗口，只在「已提权、
真正要跑代理」时才调用 `AllocConsole()` 弹出**一个**控制台窗口。
这样双击时不会出现「非管理员窗口闪一下 → UAC → 又一个窗口」。

产物在 `dist\LinuxDo加速器.exe`。控制台窗口是主要反馈渠道；
完整日志另外写到 `%TEMP%\linuxdo-accelerator\logs\accelerator.log`（UTF-8，单文件 2MB 自动轮转，保留 3 份）。

两路日志刻意不同：

**控制台**（用户看）—— 一行一个请求，只到 INFO：

```
14:23:08  接管域名：linux.do, connect.linux.do, ...（配置里的全部域名，含常用子域）..., githubassets.com
14:23:08  正在监听：127.211.73.84:443
14:23:08  已就绪，现在可以访问 https://linux.do
14:23:11  [200] GET  /                        0.43s   503.0 KB
14:23:12  [404] GET  /favicon.ico             0.21s     1.2 KB
14:23:13  [200] GET  /user_avatar/...          0.72s
14:23:15  [ERR] GET  /api/foo                 RuntimeError: 上游超时
```

行末的 `503.0 KB` 是这条响应的总大小（从上游的 `content-length` 取）；
上游没给长度（chunked 传输，如长轮询）时先显示 `0 B`，传输结束后再补一行
`↳ 实际传输 …` 给出真实字节数。

**文件**（排错用）—— 毫秒时间 + 模块:行号 + 线程名，含 DEBUG 细节：

```
2026-12-01 14:23:11.482 INFO  [proxy:259] (Thread-1 (handle)) [200] GET  /   0.43s  503.0 KB
2026-12-01 14:23:11.483 DEBUG [proxy:268] (Thread-1 (handle))     ↑ IP=104.20.16.234 ECH=是 原始字节=515070 Host=linux.do
```

启动时加 `-v` 可以把控制台也降到 DEBUG 级别。
用记事本或 VS Code 打开都正常；若用命令行 `Get-Content` 看，需加 `-Encoding utf8`。

## 用法（开发/排查）

```powershell
# 1. 生成并信任本地根 CA（会打印指纹，便于核对）
uv run python main.py ca
uv run python main.py ca --install      # 直接写入系统信任库（需管理员）

# 2. 诊断 DoH / HTTPS RR / ECH
uv run python main.py resolve linux.do
uv run python main.py ech

# 3. 把域名接管到本地（需要管理员权限）
uv run python main.py hosts on
uv run python main.py hosts show
uv run python main.py hosts off        # 还原

# 4. 启动本地终结代理（默认 127.211.73.84:443）
uv run python main.py start
uv run python main.py start --port 8443   # 443 被占用时先验证链路

# 状态
uv run python main.py status
```

浏览器访问 <https://linux.do> 即可（首次可能弹一次 CF 盾，浏览器会自动过）。

## 端口冲突

443 常被其他加速器占用（例如 **Steam++ / Watt Toolkit** 监听 `0.0.0.0:443`）。
Windows 下 wildcard 绑定会阻止本工具绑定 `127.211.73.84:443`，表现为 `WinError 10013`。
处理方式：关闭那个加速器的系统加速功能，或改用 `--port` 先验证链路。

## 单实例保证

这个程序**不会在后台堆积多个实例**。两道机制配合：

| 机制 | 作用 |
| --- | --- |
| 命名互斥体（Mutex） | 内核对象，回答「现在是否已有实例」。进程退出（哪怕被强杀）立即自动释放，不会像 PID 文件那样残留 |
| 控制端口 + 随机令牌 | 让新实例能通知旧实例优雅退出（旧实例会先还原 hosts 再走） |

具体行为：

| 操作 | 语义 |
| --- | --- |
| **双击** | 开关。已在跑 → 关闭它；没在跑 → 开启 |
| **命令行 `start`** | 接管。已有实例 → 先停掉它（它会还原 hosts）→ 再启动新的 |

控制端口默认 47823，被其他软件占用时会自动改用系统分配的随机端口，
实际端口记在 `control.port` 里 —— 所以「停止旧实例」始终能找到入口。

> 早期版本有个缺陷：命令行启动的实例没建控制通道，会变成「占了互斥体、
> 却没人能停掉」的僵尸。现在所有启动路径都会建。

## 性能设计

链路里最贵的一步是 **TLS + ECH 握手（实测约 400ms）**，所以优化的核心是「别重复握手」。

| 机制 | 作用 | 实测效果 |
| --- | --- | --- |
| **本地 HTTP/2 服务端** | 浏览器用一条连接并发所有资源，绕开 h1「同域最多 6 连接」的排队 | 6 并发一条连接 498ms |
| 上游 HTTP/2 多路复用 | 多个请求跑在同一条已握手连接的不同 stream 上 | 6 并发：1016ms → **513ms** |
| 单飞建连 | 并发时只有一个线程去握手，其余等它完成 | 并发时新建连接数 5 → **0** |
| 启动预热 | 监听后立即在后台完成解析 + 握手 | 首个请求：2247ms → **295ms** |
| 基础 SSLContext 缓存 | `load_default_certs()` 读系统证书库要 15ms，只做一次 | 省 15ms/连接 |
| 响应体 list + join | 500KB 页面被切成 ~30 帧，避免 `bytes +=` 的 O(n²) 拷贝 | 大页面更快 |

**两端都是 h2**：

```
浏览器 ──HTTP/2──▶ 本地代理 ──HTTP/2 多路复用──▶ Cloudflare
        一条连接并发               一条连接并发
```

浏览器对同域名最多开 6 条 h1 连接，一个页面 100 个资源就要排 17 轮，
每轮等一次到 CF 的往返（~200ms），光排队就 3 秒多。本地支持 h2 后
这一段排队基本消失。老客户端不支持 h2 时会自动退回 http/1.1。

并发模型：每条上游连接一个读线程负责 `recv` 并分发事件，每个请求等自己的 `Event`；
共享的 h2 状态用锁保护，socket 写单独串行化（否则两个线程的 `sendall` 会交错、破坏帧边界）。
本地 h2 服务端同理：一个读线程收帧、线程池转发、发送时遇流控窗口不足则释放锁等待 WINDOW_UPDATE。

## 目录结构

```
linuxdo-accelerator/
├─ src/                     ← 源码（平铺，不是包）
│  ├─ cli.py  config.py  doh.py  ech.py
│  ├─ ca.py   hosts.py   transport.py  proxy.py
│  └─ toggle.py  elevate.py  notice.py  instance.py
├─ assets/icon.ico
├─ dist/                    ← 打包产物（不入库）
├─ main.py                  ← 入口（把 src/ 挂到 sys.path）
├─ version_info.txt         ← exe 属性页信息
├─ pyproject.toml
└─ README.md
```

运行时数据**不在项目目录**里，也不在 exe 旁边：

| 内容 | 位置 | 为什么 |
| --- | --- | --- |
| 根 CA、服务器证书、配置、ECH 缓存 | `%LOCALAPPDATA%\linuxdo-accelerator\` | CA 必须持久：每次启动重新生成的话，系统信任库里的旧 CA 就对不上，浏览器会报证书错误 |
| 日志 | `%TEMP%\linuxdo-accelerator\logs\` | 只用于排错，不必长期保留 |

所以把 exe 放到任何目录都不会在它旁边生成文件。想彻底清干净，删这两个目录 +
从系统信任库移除证书即可（或跑 `--uninstall`）。

注意：源码是**平铺在 `src/` 下**、不做成包（无 `__init__.py`），
所以入口需要把 `src/` 加进 `sys.path`，打包时需要 `--paths src`。

## 模块职责

| 文件 | 职责 |
| --- | --- |
| `doh.py` | RFC 8484 二进制查询 + RFC 9460 HTTPS RR 解析 |
| `ech.py` | ECHConfigList 解析（config_id / kem / public_name） |
| `config.py` | 配置、多 DoH 回退、ECH 缓存、exe 感知的数据目录 |
| `transport.py` | utls(BoringSSL) 带 ECH 建连 + HTTP/2 多路复用会话池 |
| `ca.py` | 本地根 CA、域名证书签发、系统信任库安装/卸载 |
| `hosts.py` | hosts 写入与还原 |
| `proxy.py` | 本地 TLS 终结代理（h2 与 h1 双栈，按 ALPN 分流）|
| `instance.py` | 单实例保证（命名互斥体）+ 控制通道（令牌、启动/停止协商）|
| `toggle.py` | 双击开/关、一键还原 |
| `elevate.py` | UAC 提权自我重启 |
| `notice.py` | 提示弹窗 + 按需创建控制台（windowed 下 AllocConsole） |
| `cli.py` | 命令行入口 |
| `main.py` | 程序入口（无参数 = 开关） |

## 三种加速原理

本工具同时支持三种完全不同的情况：

### ① Cloudflare + ECH：加密隧道（linux.do）

linux.do 在 Cloudflare 上且开启了 ECH，所以能走「伪装 SNI」的加密通道。
这是唯一能对抗 **SNI 阻断** 的方式。

### ② 仅 DNS 污染：真实 IP 直连（GitHub 系）

实测发现 GitHub 系域名（`github.com`、`avatars/objects/user-images.githubusercontent.com`、
`githubassets.com`）**都没有 ECH**，但它们大多**只被 DNS 污染，SNI 没被封**。

所以对它们只需要：用 DoH 拿到真实 IP → 然后用明文 SNI 直连。
不需要 ECH，也不需要任何伪装。

验证方式（实测）：

| 域名 | ECH | 明文 SNI 直连 | 本工具 |
| --- | --- | --- | --- |
| `github.com` | 无 | ✅ 能握手 | ✅ 200 |
| `avatars.githubusercontent.com` | 无 | ✅ | ✅ 200 |
| `objects.githubusercontent.com` | 无 | ✅ | ✅ |
| `github.githubassets.com` | 无 | ✅ | ✅ |
| `user-images.githubusercontent.com` | 无 | ✅ | ✅ |
| `raw.githubusercontent.com` | 无 | ❌ RST | ✅ **走 jsDelivr 镜像** |

### ③ raw 的例外：URL 重写

`raw.githubusercontent.com` 没有 ECH，SNI 又被真封（所有 IP 都 RST），
直接连无解。但 jsDelivr 代理了 GitHub 仓库文件，路径可以互相转换：

```
raw:  https://raw.githubusercontent.com/<用户>/<仓库>/<分支>/<路径>
jsD:  https://<镜像>/gh/<用户>/<仓库>@<分支>/<路径>
```

所以代理层在转发前做了重写。实测三个镜像入口均可用：

| 镜像 | IP 归属 | 实测 |
| --- | --- | --- |
| `testingcf.jsdelivr.net` | Cloudflare | 200（jsDelivr 面向国内用户的入口）|
| `gcore.jsdelivr.net` | Cloudflare | 200 |
| `fastly.jsdelivr.net` | Fastly | 200 |

重写是透明的：浏览器以为自己在访问 raw，实际拿到的是镜像内容。

**已知局限**：分支名如果含斜杠（如 `feature/xxx`），这里会解析错——
raw 的 URL 本身就有歧义，无法区分「分支的一部分」和「文件路径」。
绝大多数情况分支是 `main`/`master`/`v1.0` 这类无斜杠的名字，不受影响。

### IP 解析为什么要多源合并

GitHub 的 A 记录少，且不同 IP 可达性差异极大（实测 `140.82.112.3` 能通、
`140.82.114.4` 直接超时），而私有 DoH 只返回一个。
所以现在会合并三个来源：DoH A 记录 + HTTPS RR 的 ipv4hint + 系统 DNS 兜底。
候选 IP 从 1 个变成 2~4 个，逐个尝试，大幅提高命中率。

## 使用前提（很重要）

这个工具**不是通用梯子**。它只能处理三类域名：

1. 在 Cloudflare 上且启用了 **ECH** → 走加密隧道
2. 只被 **DNS 污染**、SNI 未封 → 走真实 IP 直连
3. 上述两者都不满足但有可用镜像 → 走 URL 重写

现实里：

| 域名 | 能否加速 | 原因 |
| --- | --- | --- |
| `linux.do` | ✅ | CF + ECH |
| `github.com` / `*.githubusercontent.com` | ✅ | 仅 DNS 污染 |
| `raw.githubusercontent.com` | ✅ | 无 ECH，改走 jsDelivr 镜像 |
| `google.com` / `youtube.com` | ❌ | 既不在 CF，也无 ECH，且无可用镜像 |
| 普通国内站点 | 不需要 | 本来就能访问 |

另外：

- 根证书装的是**本机私有 CA**，不对任何第三方站点生效；
- 浏览器如果开了「安全 DNS（DoH）」，会**绕过 hosts** 导致失效，需要关掉；
- Firefox 用自己的证书库，需要单独导入 `%LOCALAPPDATA%\linuxdo-accelerator\certs\linuxdo-accelerator-ca.crt`。

## 交付给别人的方式

把 `LinuxDo加速器.exe` 单独发给对方即可。首次双击会在 `%LOCALAPPDATA%\linuxdo-accelerator\` 生成证书与配置，
日志写在 `%TEMP%\linuxdo-accelerator\logs\`——**exe 旁边不会生成任何文件**。

## 与原项目的两点差异

1. **不关闭上游证书校验。** 原项目用 `NoCertificateVerification` 无条件关闭校验，
   在它自己要对抗的网络环境里等于把会话交给中间人。这里默认开启校验（ECH 生效时
   CF 返回真实域名证书，能正常通过）。
2. **不做可执行任意命令的特权 helper。** 原项目的 root helper 通过一个 `chmod 0666` 的 socket
   接受任意命令，任意本地用户都能驱动 root 操作。这里同样有常驻进程（双击后以管理员运行），
   但控制通道只监听**回环地址**、需要**随机令牌**，且只支持一个动作：还原 hosts 并退出。
   它不能执行任意命令，也不会提升他人的权限。

## 依赖

`utls`（BoringSSL 绑定，必须——CPython 3.12 的 `ssl` 不支持 ECH）、`h2`（HTTP/2 客户端与服务端）、`cryptography`（签发证书）。

> 注意：`utls.SSLContext.set_ech_configs()` 是**非变异方法**，会返回一个新的 context。
> 写成 `ctx.set_ech_configs(x)` 而不用返回值，ECH 不会生效（只会发 GREASE 占位）。
