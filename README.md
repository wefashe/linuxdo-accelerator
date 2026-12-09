# LinuxDo 加速器

`linux.do` 及其关联站点的**本机加速器**：Python 3.12 实现，Windows 专用，以单文件 exe 交付。

它**不是通用代理**，只接管配置中列出的域名（`src/config.py` → `Config.proxy_domains`），
其余流量完全不碰。核心链路：

> 私有 DoH 取真实 IP 与 ECH 配置 → 本机用私有 CA 终结 TLS → 按域名特性选择
> 「ECH 加密隧道 / 明文 SNI 直连 / 镜像 URL 重写」发往上游。

## 主要卖点

| 卖点 | 说明 |
| --- | --- |
| 影响面最小 | 只改 hosts 的 BEGIN/END 标记块，不设系统代理；关闭窗口 / `Ctrl+C` 自动还原，强杀后再双击也能恢复干净 |
| 绕过 SNI 阻断 | 对 Cloudflare + ECH 站点，真实域名放进加密的内层 ClientHello，外层只暴露 `cloudflare-ech.com` |
| 绕过 DNS 污染 | 私有 DoH（RFC 8484）查询真实 IP，不依赖被污染的系统 DNS |
| 通过 Cloudflare 人机验证 | 本地与上游都使用 HTTP/2，TLS 指纹为 `chrome:stable`，Turnstile 在真实浏览器里完成 |
| GitHub 系加速 | DoH 多端点 + GitHub meta API + 内置段表三源合并，测速后择优 |
| raw 加速 | 默认走 jsDelivr 镜像（实测约 443KB/s）；带 `?token=` 的私有链接强制直连 |
| 零配置、单文件 | 参数全部内置，没有 config.json / 缓存文件；双击 exe 即用 |

## 能加速哪些站点

| 域名 | 加速方式 | 原因 |
| --- | --- | --- |
| `linux.do`、`idcflare.com` 家族 | ECH 隧道 | 在 Cloudflare 上且启用 ECH |
| `github.com`、`githubassets.com`、`githubusercontent.com` 及配置中逐个列出的子域 | 明文 SNI 直连 | 只被 DNS 污染，SNI 未封 |
| `ghcr.io`、`*.pkg.github.com` | 明文 SNI 直连 | 已纳入接管清单（Docker 镜像 / 包管理） |
| `raw.githubusercontent.com` | jsDelivr 镜像 | 无 ECH；明文直连可用，但可用 IP 少、吞吐约 90KB/s，默认镜像优先 |
| `google.com` / `youtube.com` | ❌ | 不在 Cloudflare、无 ECH，也无可用镜像 |
| 普通国内站点 | 不需要 | 本来就能访问 |

> hosts 是**精确匹配**，不支持通配符；配置里的每个子域都必须单独列出。

## 工作原理

```text
浏览器
  │ ① hosts 把接管域名指向本机 127.211.73.84
  │ ② 本程序用私有 CA 签发的证书完成 TLS 终结
  ↓
proxy.py（监听 443，读取明文 HTTP/1.1 或 HTTP/2）
  │ ③ 按 Host 判断归属，选择上游方式
  ↓
transport.py（utls + HTTP/2 / HTTP/1.1）
  │ ④ ECH 加密 ClientHello / 明文 SNI 直连 / 镜像 URL 重写
  ↓
Cloudflare / GitHub / jsDelivr
```

## 环境搭建（开发者）

### 环境要求

- Windows 10 / 11（依赖 `ctypes`、`certutil`、hosts、UAC）
- Python >= 3.12
- [uv](https://docs.astral.sh/uv/)（依赖与虚拟环境管理）
- 运行「开启」需要管理员权限

### 源码运行

```powershell
uv sync                                            # 安装依赖
.venv\Scripts\python.exe main.py --help            # 命令总览
.venv\Scripts\python.exe main.py start             # 只起代理，不碰 hosts（调试）
.venv\Scripts\python.exe main.py resolve linux.do  # 分层诊断：解析 → 加密 → 握手
.venv\Scripts\python.exe main.py status            # 查看配置与环境状态
```

> `src/` 是平铺模块而非包，**必须经由 `main.py` 启动**（它负责把 `src/` 挂到
> `sys.path`），不能 `python -m src.cli`。
>
> 注意：`start` 若发现已有实例在跑，会先停掉它；旧实例退出时会还原 hosts，
> 而 `start` 本身不写 hosts。

### 打包

```powershell
uv run pyinstaller --noconfirm --clean "LinuxDo加速器.spec"
# 产物：dist/LinuxDo加速器.exe
```

> 推荐使用 spec；`main.py` 尾部注释里还保留一套旧的 PyInstaller 命令行参数，
> 两者的 `--optimize` / `--noupx` 等细节未必完全一致，排查产物差异时注意区分。

### 代码风格

```powershell
uvx ruff check .
```

> ruff 未列入 dev 依赖，用 `uvx` 临时运行；当前没有自动化测试与 CI。

## 使用方式（最终用户）

最终用户不需要安装 Python。打包后只有一个 `LinuxDo加速器.exe`，单独发给对方即可：

| 操作 | 效果 |
| --- | --- |
| **双击** | UAC 提权后在一个控制台窗口中开启：装证书 + 改 hosts + 起代理，就绪后自动打开 `linux.do` |
| **再次双击** | 已有实例在跑时，把它的窗口提到前台，**不会停止**；停止请用 `--stop` 或关闭窗口 |
| **关闭控制台窗口** | 停止并自动还原 hosts（程序显式捕获关窗事件） |
| **Ctrl+C** | 停止并自动还原 |
| `--stop` | 停止后台实例并还原 hosts |
| `--uninstall` | 一键还原：停代理、撤 hosts、卸载根证书 |
| `--status` | 查看当前状态 |

命令行子命令（排查 / 调试）：

| 命令 | 用途 |
| --- | --- |
| `fetch <url>` | 不经浏览器直接验证隧道；退出码 0 = 2xx/3xx |
| `resolve [域名...]` | 分层诊断：DoH 解析 → ECH 配置 → 握手；不填域名则诊断全部接管域名 |
| `ech [域名...]` | 查看 ECH 缓存来源与配置摘要 |
| `ca --install` | 生成并安装根 CA，打印 SHA-256 指纹 |
| `hosts on/off/show` | 写入 / 移除 / 查看 hosts 标记块 |
| `start [--host] [--port]` | 只起代理，不碰 hosts（调试）；若已有实例在跑，会先停掉它（旧实例退出时还原 hosts） |
| `status` | 打印内置配置与环境状态 |
| `-v` / `--verbose` | 控制台输出 DEBUG 日志（排错用，全局参数） |

> `--status` 是双击模式的 5 行摘要（无控制台时弹窗）；`status` 子命令输出完整配置与环境。

控制台会按「域名族」打印接管范围，并实时打印每个请求：

```text
14:23:08  接管域名（8 个域名族）：
14:23:08    linux.do 及 12 个子域
14:23:08    idcflare.com 及 1 个子域
14:23:08    github.com 及 12 个子域
14:23:08  已就绪，现在可以访问 https://linux.do
14:23:11  [200] GET  /                        0.43s   503.0 KB
14:23:12  [404] GET  /favicon.ico             0.21s     1.2 KB
14:23:15  [ERR] GET  /api/foo                        -         -  连接超时（linux.do）
```

（「正在监听 127.211.73.84:443」是 DEBUG 行，只在 `-v` 或日志文件里出现。）

行末数字是响应总大小；上游用 chunked 传输（如长轮询）时先显示 `0 B`，传输结束后
补一行 `↳ 实际传输 …` 给出真实字节数。

## 使用前提与已知限制

只处理三类域名：

1. 在 Cloudflare 上且启用了 **ECH** → 走加密隧道；
2. 只被 **DNS 污染**、SNI 未封 → 用 DoH 取真实 IP 后明文直连；
3. 有可用镜像 → 走 URL 重写（目前仅 `raw.githubusercontent.com` 的 jsDelivr 镜像）。

另外：

- 根证书是本机私有 CA，只对配置里的域名生效，不对任何第三方站点生效；
- 浏览器开启「安全 DNS（DoH）」会**绕过 hosts**，需要关掉；
- Firefox 使用自己的证书库，需要单独导入
  `%LOCALAPPDATA%\linuxdo-accelerator\certs\linuxdo-accelerator-ca.crt`；
- `443` 端口被其它加速器（如 Steam++ / Watt Toolkit）占用时会启动失败，关掉对方的
  「系统加速」即可；
- 当前没有自动化测试与 CI，改动后按 `AGENTS.md` §6 手工验收。

## 数据与日志位置

| 内容 | 位置 |
| --- | --- |
| 根 CA、服务器证书 | `%LOCALAPPDATA%\linuxdo-accelerator\certs\` |
| 日志（5MB × 5 份轮转） | `%TEMP%\linuxdo-accelerator\logs\` |

**配置与 ECH 缓存全部保存在内存，不落盘**（没有 `config.json` / `ech-cache.json`）。
`exe` 旁边不会生成任何文件，放在任何目录都行。

证书必须持久保存：重新生成会让系统信任库里的旧 CA 对不上，浏览器会报证书错误。

## 卸载

```powershell
LinuxDo加速器.exe --uninstall
```

它会把根证书从系统信任库移除。想手动清理：删除上面两个目录，并在
`certmgr.msc` →「受信任的根证书颁发机构」中删除 `LinuxDo Accelerator Local CA`。

## 项目结构

```text
main.py                 入口：把 src/ 挂到 sys.path 后调用 cli.main()
src/                    平铺模块（无 __init__.py）：cli / toggle / proxy / transport /
                        config / doh / ech / ca / hosts / instance / notice / elevate
LinuxDo加速器.spec      PyInstaller 打包配置
version_info.txt        exe 版本资源
pyproject.toml          依赖与 ruff 配置
plan.md                 功能全景、实现原理、已知缺口、迭代计划（AI 权威描述）
AGENTS.md               AI 协作约定与硬性约束
```

## 依赖

- `utls`：BoringSSL 绑定，ECH 必需（CPython 3.12 的 `ssl` 不支持）
- `h2`：HTTP/2 客户端与服务端
- `cryptography`：生成根 CA 与服务器证书
