# AGENTS.md — 给接手本项目的 AI / 协作者的约定

本文件只写「读代码前必须先知道的事」和「改动时必须遵守的约束」。三份文档分工：

- `README.md`：面向人类开发者——项目简介、环境搭建、功能卖点与用法；
- `plan.md`：功能与实现的唯一权威描述、已知缺口、迭代计划与工作流程；
- 本文件：AI / 协作者必须遵守的约定与硬性约束。

## 0. 工作流程（每次任务必走）

顺序固定：**列方案（通俗中文，含影响范围与验收）→ 用户确认 → 更新 `plan.md` →
按 `plan.md` 写代码 → 复查（影响面 / 注释 / 日志 / 死代码）→ 递增版本 → 清理临时文件**。
用户确认之后才动 `src/`。完整规则见 `plan.md` §0；日志格式见 `plan.md` §2.1
「日志（一条日志，两种读者）」。

## 1. 项目定位

`linux.do` 及其关联站点的本机加速器（Python 3.12 / Windows 专用 / 单文件 exe 交付）。

链路：私有 DoH 取真实 IP 与 ECH 配置 → 本机用私有 CA 终结 TLS → 再以上游明文或
ECH 加密的 ClientHello 发出去。**不是通用代理，只处理 `proxy_domains` 里的域名。**

## 2. 目录与模块职责

```text
main.py                 入口：把 src/ 挂到 sys.path 后调用 cli.main()
pyproject.toml          依赖与 ruff 配置（line-length = 100）
LinuxDo加速器.spec      PyInstaller 打包配置（--onefile --windowed）
version_info.txt        exe 版本资源（版本随 pyproject.toml 同步，不手改）
pyrightconfig.json      extraPaths = src
src/                    平铺模块，不是包（无相对导入、无 __init__.py）
```

| 模块 | 职责 | 实际依赖（import） |
| --- | --- | --- |
| `src/cli.py` | 参数解析与子命令分发（`fetch / resolve / ech / ca / hosts / start / status`） | → ca、config、doh、ech、hosts、notice、transport；toggle（`_run` 内）、instance/proxy（`cmd_start` 内）延迟导入 |
| `src/toggle.py` | 双击开关的编排：开启 = 装证书 + 改 hosts + 起代理；关闭 = 还原 | → ca、config、elevate、hosts、instance、notice、proxy |
| `src/proxy.py` | 本地 TLS 终结代理：收浏览器请求，决定走上游直连 / ECH / 镜像重写 | → ca、config、instance、transport |
| `src/transport.py` | 上游传输层：DoH 解析候选 IP、测速与两轮探测、TLS（utls）、HTTP/1.1 与 HTTP/2、连接池 | → doh、config |
| `src/config.py` | 文件路径、日志配置、全部可调参数 `Config`、ECH 配置多级缓存 `EchProvider` | → doh、ech |
| `src/doh.py` | RFC 8484 DoH 报文构造与解析、HTTPS RR（含 ECH 参数）、A/AAAA、连接池 | 无内部依赖 |
| `src/ech.py` | 解析 Cloudflare 下发的 ECHConfig 列表（版本 `0xFE0D`） | 无 |
| `src/ca.py` | 生成本地根 CA 与服务器证书、certutil 写入/移除系统信任库 | 无 |
| `src/hosts.py` | hosts 标记块写入 / 移除 / 查询（BEGIN/END 包裹，原子写） | → elevate |
| `src/instance.py` | 命名互斥体做单实例、控制端口 + 令牌做优雅停止、聚焦已有控制台 | → config |
| `src/notice.py` | 弹窗与按需创建控制台（`--windowed` 下没有 stdout 时的兜底） | 无 |
| `src/elevate.py` | 管理员检测与 UAC 自我提权 | 无 |

依赖方向以实际 import 为准（`grep -n '^\(from\|import\) ' src/*.py` 可复核）：
`cli → toggle → proxy → transport → doh`，`config → {doh, ech}`（**config 不是最底层**），
`hosts → elevate`，`instance → config`。`ech` 只被 `config` 使用，`transport` 不直接依赖它。
**不要引入反向依赖或环形导入。**

## 3. 常用命令

```powershell
uv sync                                          # 装依赖（Python >= 3.12）
.venv\Scripts\python.exe main.py --help          # 命令总览
.venv\Scripts\python.exe main.py start           # 只起代理，不碰 hosts（调试用）
.venv\Scripts\python.exe main.py resolve linux.do  # 分层诊断：解析 → 加密 → 握手
.venv\Scripts\python.exe main.py status / --status # 查看状态
.venv\Scripts\python.exe main.py --uninstall     # 一键还原（停代理、撤 hosts、卸证书）
uv run pyinstaller --noconfirm --clean "LinuxDo加速器.spec"   # 打包到 dist/
```

`src/` 未做成包，因此**必须经由 `main.py` 启动**（它负责把 `src/` 挂到
`sys.path`），不能 `python -m src.cli`。

## 4. 硬性约束

**版本号（每次代码变动都递增）：** 唯一手工修改点是 `pyproject.toml` 的 `version`
（修复/小改动 patch +1，不兼容改 minor）。`version_info.txt` 由打包时
`LinuxDo加速器.spec` 自动同步，**不要手改**；源码与 exe 都通过 `config.app_version()`
读版本，日志首行 `启动 vX.Y.Z` 可直接核对。

1. **不新增本地文件**：除 `%LOCALAPPDATA%\linuxdo-accelerator\` 下的证书（含
   `.server-domains` 域名指纹）与 `%TEMP%\linuxdo-accelerator\logs\` 下的日志外，程序不得写任何文件。
   `hosts.py` 原子写所需的同目录瞬时临时文件 `hosts.linuxdo-tmp` 除外
   （`os.replace` 后即消失）。配置全部内置在 `Config` 默认值里，没有
   config.json / ech-cache.json（历史上落过盘，已刻意改回纯内存）。
2. **不改变影响面**：只接管 `Config.proxy_domains` 中的域名，不许改成系统代理或
   全局劫持。hosts 是精确匹配，新增子域必须逐个列出。
3. **不关闭上游校验**：`verify_upstream` 保持 `True`，不要为了「能连上」退回
   不校验证书的做法。
4. **中文注释讲原因**：本项目的注释解释「为什么这样取值 / 为什么不能用另一种
   做法」并附实测数据。新增逻辑要延续这个风格，只写「做了什么」的注释没有价值。
5. **代码风格**：单引号、`from __future__ import annotations`、行宽 100、
   函数与变量 `snake_case`；日志用模块级 `log = logging.getLogger(__name__)`。
   `print` 只允许出现在 `cli.py` 的命令结果输出（以及 `toggle.show_status` 的文本），
   代理 / 传输 / 存储代码一律用 `log`。
6. **不许假设控制台存在**：打包为 `--windowed` 后 `sys.stdout/stderr` 是 `None`，
   用户可见反馈走 `notice` 与日志。
7. **Windows 专有调用要兜底**：`ctypes`、`certutil`、hosts 路径等失败不能让进程
   崩在无提示状态，至少 `log` + 弹窗。
8. **权限模型**：「开启」需要管理员（UAC 提权），「停止」由已是管理员的常驻进程
   执行，避免二次弹窗；改动 toggle/instance 时不要破坏这一点。
9. **资源收尾**：任何中途退出路径都要还原 hosts、关闭监听 socket；强杀不算
   合法退出，程序必须自己捕获关窗 / `Ctrl+C` / `Ctrl+Break`。

## 5. 改动的定位入口

| 想改什么 | 去哪里 |
| --- | --- |
| 接管哪些域名 | `src/config.py` → `Config.proxy_domains`（hosts 不认通配符） |
| 超时、探测轮次、候选上限 | `src/config.py` → `Config` 对应字段（附带实测依据的注释） |
| DoH 端点（含 GitHub 独立端点） | `src/config.py` → `doh_endpoints` / `github_doh_endpoints` / `endpoints_for()` |
| 镜像重写与直连优先策略 | `src/proxy.py` → `_rewrite_mirror`、`_fetch_upstream`；开关在 `raw_direct_first` |
| 上游 TLS / ECH / h2 | `src/transport.py` → `open_tls`、`_H2Session`、`request` |
| 证书路径与信任库 | `src/ca.py`；注意证书必须持久化，重新生成会让已安装的 CA 对不上 |
| 命令行界面文案 | `src/cli.py`（`_CNArgumentParser` / `_CNHelpFormatter`，界面全中文） |
| 文档与实现不一致 | `plan.md` §4.1（改动前先看，避免踩到已知缺口） |
| 日志前缀含义 | `plan.md` §2.4「日志前缀」（`[learn]` / `[pick]` / `[perf]` 等） |

## 6. 验收方式

当前**没有自动化测试、没有 CI**，交付前按下面的清单手工验证，并在回复里贴出实际输出：

1. `uv sync` 后 `python main.py --help`、`python main.py status` 正常输出。
2. `python main.py resolve linux.do` 能拿到 IP 与 ECH 配置（无网络环境说明原因）。
3. `python main.py start` 后 `fetch https://linux.do/` 返回 200（偶发 403 是 Cloudflare
   对无 cookie 请求的挑战，重试即可），控制台日志有请求行。
4. 打包后双击 exe：只弹一个控制台窗口、不要求二次 UAC、就绪后打开浏览器；
   关闭窗口后 hosts 标记块已消失、443 端口已释放。
5. `--uninstall` 后系统信任库无 `LinuxDo Accelerator Local CA`。
6. 代码风格：`uvx ruff check .`（ruff 未列入 dev 依赖，用 uvx 临时运行）。
7. 改完自查：影响范围、关键注释、关键日志、死代码——见 `plan.md` §0 第 5 条。
