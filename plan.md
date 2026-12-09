# plan.md — 功能全景 · 实现原理 · 迭代计划

## 0. 工作流程（硬性规则）

本文件是本项目**功能与实现的唯一权威描述**。文档分工：`README.md` 面向人类开发者
（简介、环境搭建、卖点与用法）；本文件是功能与实现的单一事实来源；`AGENTS.md`
是 AI 协作约定与硬性约束。每次任务按以下顺序执行，缺一不可：

1. **方案先行，用户确认**：任何新增功能、功能变更、行为调整（包含超时/候选数等
   参数语义变化）之前，先用通俗中文写清「要做什么、为什么、影响哪些模块与用户
   可见行为、怎么验收」，更新到本文对应章节；**用户明确同意后才动 `src/`**。
2. **改完代码回填文档**：实现与文档不一致时以文档为准修正代码，或同步修订文档并
   在「变更记录」里写明原因；不允许长期存在「代码这样、文档那样」。
3. **删除功能同样先改文档**：注明删除原因与替代方案，避免后来者重新加回来。
4. **验收必须可复现**：每条功能点都要有可执行的验收方式（命令、观察点）。
5. **改完代码必复查**：逐项核对影响范围是否符合预期、是否波及其它功能、关键逻辑
   是否有讲原因的中文注释、关键路径是否有日志、是否留下死代码或无效代码。
6. **关键路径留日志**：连接、握手、重试、回退、错误、状态切换等关键位置必须写入
   日志文件，格式与字段遵循 §2.1「日志（一条日志，两种读者）」；日志要让 AI 与
   维护者只看日志就能定位问题，文案写清「发生了什么、对象是谁、下一步会怎样」。
7. **收尾清现场**：任务完成前删除本次产生的临时文件、临时目录与调试脚本，
   `git status` 只保留有意交付的改动。

### 阅读指引

| 目的 | 先读 |
| --- | --- |
| 第一次接触项目 | §1 总览 → §2 对应模块 → §4 已知缺口 |
| 准备改代码 | §0 工作流程 → `AGENTS.md` §5 改动定位 → 对应模块章节 → §4.1 |
| 改完复查 | §0 第 5 条 → §2.1 日志格式 → §6 追加变更记录 |

---

## 1. 总览

### 1.1 一句话原理

用私有 DoH 拿真实 IP 与 ECH 公钥 → 在本机用私有 CA 终结 TLS 读到明文请求 →
再以「ECH 加密的 ClientHello / 明文 SNI 直连 / 镜像 URL 重写」三种方式发往上游。

### 1.2 端到端链路

```text
浏览器
  │  ① hosts 把目标域名指向 127.211.73.84（本机回环段）
  │  ② TLS 握手：本程序用私有 CA 签发的域名证书回应
  ↓
proxy.py（监听 443，TLS 终结，能读到明文 HTTP）
  │  ③ 解析请求（HTTP/1.1 或 HTTP/2），按 Host 判断归属
  │  ④ 选择上游方式（ECH / 直连 / 镜像）
  ↓
transport.py（utls + h2/h1 客户端）
  │  ⑤ ECH 生效时外层 SNI 写 public_name，真实域名在加密的内层
  ↓
Cloudflare / GitHub / jsDelivr
  │  ⑥ 响应回写到浏览器（含 chunked、长轮询、流式）
  ↓
浏览器
```

### 1.3 三条加速路径（同一份代码，按域名特性分流）

| 路径 | 适用域名 | 手段 | 依赖 |
| --- | --- | --- | --- |
| ① ECH 隧道 | `linux.do`、`idcflare.com` 家族 | DoH 取 HTTPS RR 里的 ECHConfigList，交给 utls 放进 ClientHello；外层 SNI 伪装成 `public_name`（实测 `cloudflare-ech.com`） | `utls`（BoringSSL） |
| ② 明文 SNI 直连 | GitHub 系 | DoH 多端点 + GitHub meta API + 内置段表**三源合并**，测速后择优；明文 SNI 握手，只解决 DNS 污染 | `doh` + `transport` |
| ③ 镜像重写 | `raw.githubusercontent.com` | 转发前把 URL 改写到 jsDelivr 入口（`testingcf` / `gcore` / `fastly`） | `proxy._rewrite_mirror` |

判定入口：`proxy._fetch_upstream()`。**这是新增站点支持时必须先想清楚的地方。**

### 1.4 模块依赖（单向，无环）

```text
main.py      → cli.py
cli.py       → {toggle, ca, doh, ech, hosts, notice, transport, config}
toggle.py    → {proxy, ca, hosts, instance, notice, elevate, config}
proxy.py     → {transport, ca, instance, config}
transport.py → {doh, config}
config.py    → {doh, ech}
hosts.py     → elevate
instance.py  → config
ca / doh / ech / elevate / notice：无内部依赖
```

- `config` 不是最底层：它依赖 `doh`（查 HTTPS RR）与 `ech`（解析配置）。
  因此 `ech` 只被 `config` 使用，`transport` 不直接依赖 `ech`。
- `cli` 对 `toggle` 是函数内延迟导入（`_run` 按子命令分发），运行时仍算依赖。
- 新增依赖前先确认方向：任何反向边或环都会破坏「底层模块不感知上层」的约定。

`src/` 是平铺模块而非包，模块间用绝对导入；入口 `main.py` 负责把 `src/`
挂到 `sys.path`。

---

## 2. 功能点与实现原理

以下按**数据流顺序**排列（配置 → 协议解析 → 传输 → 代理 → 系统集成 → 入口），
每节固定四块：职责、接口、实现要点、已知坑/不一致。实现前先读本节与 `AGENTS.md`。

### 2.1 src/config.py — 路径、日志、参数、ECH 缓存

**职责四件事**：文件放哪、日志怎么输出、定义全部可调参数、获取并缓存 ECH 配置。

**路径**

- `data_dir()` = `%LOCALAPPDATA%\linuxdo-accelerator`（证书放在这）：必须持久，否则每次启动重生 CA
  会让系统信任库里的旧 CA 对不上；用户私有目录，别人默认读不到私钥；目录名用英文避开中文路径问题。
- `log_dir()` = `%TEMP%\linuxdo-accelerator\logs`，先 `resolve()` 把 8.3 短名（`WENFS3~1`）还原，
  方便用户直接复制路径打开。
- 两个路径都缓存在模块级变量（导入期会连续调用多次）。
- `cleanup_stale_mei()`：只在 `sys.frozen` 下清理 PyInstaller 遗留的 `_MEI*` 解压目录，
  必须同时满足六条（非当前 `_MEIPASS`、目录含 `utls` 与 `cryptography`、超过 24h、删不掉就跳过）。

**日志（一条日志，两种读者）**

| 输出 | 级别 | 格式 |
| --- | --- | --- |
| 控制台 | INFO（`-v` 降到 DEBUG，开发模式 `detailed_console` 直接 DEBUG） | `HH:MM:SS  消息` |
| 文件 | DEBUG（全收） | `时间.毫秒 级别 pid=… [模块:行号] (线程) 消息`，5MB × 5 份 |

- `_AsyncConsoleStream`：控制台写入丢给 daemon 写线程（队列 8192），**队满丢日志而不阻塞业务线程**。
  原因：Windows 控制台一旦被拖选，所有 `WriteConsole` 阻塞，logging handler 带锁 → 全部 worker 卡死（实测卡 52 分钟）。
- `_FlushCloseFileHandler`：父进程 tail 模式专用，每写一条就关句柄，避免与子进程争抢导致轮转 rename 失败。
- `_SafeRotatingFileHandler`：轮转失败时**继续写原文件**并在 60s 内不重试。否则 Windows 上只要有别的句柄
  打开着日志，`os.rename` 抛错后 logging 会静默丢弃后续所有写入。
- `configure_logging()` 可重复调用：先摘掉全部旧 handler（并 close 旧异步流），再按新参数重建——
  打包后 `AllocConsole()` 新开窗口时需要把日志重新绑到新流上。
- `hpack` / `h2` 压到 WARNING，否则一次请求几千行帧日志会淹没业务日志。
- 文件日志创建失败（`OSError`，如目录只读/磁盘满）只记 debug，退化为纯控制台，不阻断启动。
- `milestone(step, total, stage, **kv)` 固定输出 `[milestone] n/N 阶段: k=v`，双击路径 7 步、
  `start` 子命令 4 步（两套编号），`Select-String '启动里程碑'` 可串起整条启动链。
- 每条进程启动首条 INFO 记录 `启动 vX.Y.Z（exe/源码，Python x.y.z）`；`config.log_snapshot(cfg)`
  把关键参数压成一行 DEBUG（TTL / 超时 / 探测数 / 端点 / 日志上限）。
  没有这两条，改过参数后旧日志无法说明当时的值，也分不清跑的是哪一版。
- 停止路径也有里程碑：`stop()` 3 步（通知实例 → 等待退出 → 还原 hosts）；关窗路径 2 步
  （清理 → 关闭监听），`total` 不同，日志里能区分。

**版本号（唯一手工修改点 = `pyproject.toml`）**

- 源码运行：`config.app_version()` 读仓库根 `pyproject.toml`（`tomllib` + `lru_cache`，只读一次）。
- 打包运行：exe 里没有 pyproject，改读 **exe 自身的版本资源**（ctypes）；
  该资源由 `LinuxDo加速器.spec` 在打包时从 pyproject 写入 `version_info.txt`（幂等：版本一致时不改文件）。
- 读取失败一律回退初始版本 `APP_VERSION_FALLBACK = '0.1.0'`，不影响启动
  （界面与日志不会出现 `vunknown`）。

**Config（纯内存，无配置文件）**

| 字段 | 默认 | 含义 |
| --- | --- | --- |
| `doh_endpoints` | `https://aaa.ddd.oaifree.com/query-dns` | 权威端点，所有域名使用 |
| `github_doh_endpoints` | `doh.pub`、`dns.alidns.com` | **仅 GitHub 域名**使用（它们对 linux.do 返回污染 IP） |
| `ech_fallback_domain` | `jsdelivr.com` | 共用 CF 公钥的备用域名 |
| `raw_direct_first` | `False` | 默认镜像优先；`?token=` 链接强制直连 |
| `raw_direct_timeout` | `15.0` | raw 直连超时（半死 Fastly IP 不能等 60s） |
| `raw_mirrors` | testingcf / gcore / fastly | jsDelivr 三个入口，按序尝试 |
| `proxy_domains` | 49 个 | linux.do / idcflare 家族、GitHub 主域与常用子域、`ghcr.io`、`githubstatus.com`、`api.githubcopilot.com`、4 个 `*.pkg.github.com`；hosts 精确匹配，子域必须逐个列出 |
| `listen_host` / `listen_port` | `127.211.73.84` / `443` | 不用 127.0.0.1，避开本地软件抢端口 |
| `hosts_ip` | `None` | hosts 指向的 IP；空则用 `listen_host`（`0.0.0.0` / `::` 会替换为 `127.0.0.1`） |
| `ech_cache_ttl` | `3600` | ECH 配置缓存（正结果） |
| `ech_negative_ttl` | `60.0` | 「确认无 ECH」的否定缓存；60s 保证 DoH 短故障后一分钟内自愈 |
| `idle_reset_seconds` | `1800.0` | 无访问超过该时长（锁屏/休眠后）就重建上游会话与 ECH 缓存 |
| `connect_timeout` / `tcp_connect_timeout` | `3.0` / `1.5` | TLS 握手 / TCP 建连超时（拆开的原因见 §3） |
| `probe_timeout` / `probe_top_n` | `2.0` / `15` | h2 预检单候选超时 / 第一轮探测个数 |
| `max_candidates` / `rank_timeout` | `32` / `1.0` | 单域名候选上限 / 测速排序预算 |
| `read_timeout` | `60.0` | 必须比握手大：Discourse 长轮询会故意挂几十秒 |
| `verify_upstream` | `True` | 不关上游证书校验 |
| `control_port` | `47823` | 控制通道 |
| `github_meta_*` | 启用 / TTL 24h / 最多 16 个 / 主流程等 1.5s + 0.3s | GitHub IP 段来源之一（后台抓取预算 6s） |

- `endpoints_for(host)`：GitHub → 权威 + 专用；其它 → **只用权威**。GitHub 的判定基准是
  `GITHUB_SUFFIXES` 三个后缀（`github.com` / `githubusercontent.com` / `githubassets.com`）；
  `ghcr.io`、`githubstatus.com`、`api.githubcopilot.com` 虽被接管，但只用权威端点。
- `hosts_target`：`0.0.0.0` / `::` / 空 → `127.0.0.1`（通配地址写进 hosts 会导致所有站点打不开）。
- `matches(host)`：后缀匹配但要求「全等」或「以 `.规则` 结尾」，防 `notlinux.do` 误判。
- `domain_groups()`：按最短父域名分组，仅用于日志／`status` 展示。
- `is_github_host()` 放在 config（而不是 transport）是为了**避免循环导入**：`endpoints_for` 也要用。

**EchProvider（四级回退 + 单飞）**

1. 内存缓存（命中 0 次网络）——含**否定缓存**（确认无 ECH，TTL = `ech_negative_ttl` = 60s），
   否则 GitHub 每个请求都要花 ~600ms 重查 DoH。60s 是为了让 DoH 短暂故障后**一分钟内自愈**。
2. 查目标域名 HTTPS RR。
3. 查 `ech_fallback_domain`（仍用**原 host** 选端点）：CF 全球边缘共用同一组密钥，
   实测 linux.do 与 jsdelivr.com 的 ECHConfigList 逐字节相同。
4. 用过期的旧缓存兜底（宁旧不无）。

- **失败与「无记录」已分离（2026-12-06）**：`doh.https_record` 查询失败时**抛异常**，
  `EchProvider._fetch` 捕获后只记录原因、**不写否定缓存**；只有「查询成功但没有 HTTPS 记录 /
  ech 参数为空」才写否定缓存。第③级备用域名回退只在**报文解析类失败**（`ValueError`）时执行——
  端点级失败（超时 / HTTP 错误）说明同一端点已不可用，再问一次只是白等一倍超时。
  这修掉了「端点超时 → 当成无 ECH → 明文 SNI 被 RST → 长时间瘫痪」的放大器（原缺陷见 §4.1）。
- `describe(host)`：`ech` 子命令使用的可读摘要；解析失败只影响显示，不会让命令崩掉。
- 单飞锁 `_ech_lock(host)`：同域名并发首访只一个线程查 DoH，其余等锁后重查缓存；
  `use_cache=False` 时强制刷新、不占锁。
- 缓存值三态：`None` 未缓存/已过期、`b''` 否定缓存、`bytes` 真实配置；**直接存 bytes**（早期的 base64 只是磁盘格式遗留）。

### 2.2 src/doh.py — DoH 查询与 HTTPS RR 解析

**职责**：拼 DNS 报文、以 RFC 8484 二进制格式发 DoH 请求、解析 A / AAAA / HTTPS 记录。
「用哪个端点、失败怎么回退、缓存多久」不在这里，在 `config.py`。

**对外接口**

| 接口 | 行为 |
| --- | --- |
| `build_query(name, qtype)` | 手写查询报文：头部 12 字节（ID 固定 `0x1234`、标志 `0x0100` 即 RD=1、问题数 1）、qname 长度前缀编码、qtype + qclass=IN |
| `parse_records(buf)` | 校验 RCODE=0，跳过问题区，按「类型/类/TTL/rdlen」切出答案数据 |
| `parse_https(rdata)` | 解析 HTTPS RR：优先级、target、参数键 1=alpn / 4=ipv4hint / 5=ech / 6=ipv6hint |
| `query(endpoint, name, qtype)` | 单端点查询；连接池复用；`TIMEOUT=4.0`；超时与连接类错误都**换新连接重试一次**（共 2 次），重试前退避 `_RETRY_BACKOFF=0.2s`；HTTP 非 200 抛 `RuntimeError`，不重试 |
| `https_record(name, endpoints)` | **按序尝试全部端点**；全部失败抛最后一个异常（不再吞成 `None`）；查询成功但没有 HTTPS 记录返回 `None`；报文损坏则换下一个端点；多条记录取第一条 |
| `addresses(name, endpoints, qtype, want, total_timeout, multi)` | 默认 `want=3`、`total_timeout=5.0`；`multi=False` 按序尝试端点、全败抛异常；`multi=True` 并发全部端点、单点失败仅 debug、够 `want` 个提前返回、全败抛 `RuntimeError`、总超时后返回已收集候选 |

**实现要点**

- 域名压缩指针：跳过时识别 `byte & 0xC0 == 0xC0` 即占 2 字节；但 HTTPS RR 内部的 target
  按 RFC 9460 **禁止压缩**，遇到直接抛错而不是硬猜。
- ECH 语义：HTTPS RR 里键 5 的值为**空字节**表示「该域名明确不使用 ECH」→ 存 `None`；
  与「没有这个键」（`None`）在本项目里用法一致，但解析处保留了 `val or None` 的区分注释。
- 连接池：`queue.Queue` per endpoint，每端点上限 `_CONNS_PER_ENDPOINT=4`；
  返回健康连接入池、超出上限直接 `close()`；出错时按单条或整池丢弃。
- 请求头必须同时带 `Content-Type` 与 `Accept: application/dns-message`，
  否则服务端可能返回 HTML 错误页。
- HTTPS RR 参数段解析遇到越界时静默 `break`，丢弃后续参数（不抛错），这是刻意的容错。
- `multi=True` 只给 GitHub 用：`github.com` 的 A 记录只返回 1 条，且不同 DoH 给出的 IP
  不同（权威端点给 140.82.x，`doh.pub` 给 20.x）。linux.do / idcflare **绝不能**用
  `doh.pub` / `alidns`，实测返回 Facebook 段污染 IP（`157.240.3.50`、`31.13.85.169`），
  用它握手会直接被 RST。

**常见坑**

- `_post_once` 必须**先 `resp.read()` 再判状态码**，否则响应体残留在连接里，
  下一次复用这条连接会错位。
- hint 解析上界用 `range(0, len(val) - 3, 4)` / `- 15, 16)`，尾部不足一个地址的残片直接丢弃，
  否则 `ipaddress` 构造会抛错，把整条 HTTPS RR 解析弄挂。
- `TIMEOUT` 从 15s → 6s → 4s：实测唯一可用权威端点正常时 1s 内返回，4s 足够；配合「超时后换连接重试一次」，
  最坏 8s，而不是旧实现的「一次超时就放弃」。实测端点结论：`cloudflare-dns.com` / `dns.google` /
  `dns.quad9.net` / `dns.adguard-dns.com` 全部超时或被 RST，`doh.pub` 返回空 ech（会诱导明文 SNI 而不可用），
  因此默认端点列表仍只有 oaifree，但代码保留多端点回退机制。

### 2.3 src/ech.py — ECHConfig 解析

**职责**：把 DNS 下发的一段 `ECHConfigList` 二进制读懂，用于**显示和调试**（`ech` 子命令）。
真正的加密由 utls/BoringSSL 直接吃原始字节，本模块不参与封装。

**接口**

- `parse_list(raw) -> list[EchConfig]`：外层「总长 2 字节 + 若干条」，每条「版本 2 + 长度 2 + 内容」。
- `parse_best(raw) -> EchConfig | None`：取第一条可解析项（CF 下发的顺序即优先级）。
- `EchConfig.describe()`：一行摘要，`kem` 属性把编号翻译成 `X25519` / `X25519MLKEM768` 等。

**实现要点**

- 只认版本 `ECH_VERSION = 0xFE0D`（RFC 9849）。其它版本号跳过。
- 内容布局：`config_id(1) | kem_id(2) | pk_len(2) | public_key | cs_len(2) | cipher_suites | max_name_len(1) | name_len(1) | public_name | extensions`。
  越界校验并不完全对称：`public_key` 越界会抛 `ValueError`；`cipher_suites` 声称长度超出
  剩余字节时切片静默截断，后续报「缺少 public_name 段」（错误信息会误导，见 §4.1）。
- 容错策略：单条配置解析失败只 `log.debug` 跳过，**不整体失败**——一条畸形数据不该让程序
  失去全部 ECH 能力（等价于直接断网）。
- 例外：`public_name` 长度越界时刻意**不**抛错（切片自然截断），让上层握手明显失败，
  比丢掉整条配置更容易定位。`parse_list` 对「条目长度与声称不符」的配置只跳过该条。
- 真正被用到的字段只有 `public_name`（外层伪装 SNI）与 `public_key`；
  `cipher_suites` / `kem` 仅用于打印。

### 2.4 src/transport.py — 上游传输（最大模块）

**职责**：解析真实 IP、选最优 IP、建 TLS（带 ECH）、跑 HTTP/2 与 HTTP/1.1、维护会话池与学习记录。

**四个前提**

1. 必须用 `utls`（BoringSSL 绑定）：ECH 只有 BoringSSL 实现，CPython `ssl` 不支持。
2. TLS 指纹设 `chrome:stable`，HTTP 层还要用 `ctx.http_header_for_fingerprint()` 拿 Chrome 默认头；
   Turnstile 会检查「握手像 Chrome 但只会说 HTTP/1.1」这个矛盾。
3. h2 多路复用是刚需：一条 TLS+ECH 握手约 400ms，一页几十个资源不能逐个握手。
4. 上游证书校验默认开启（`verify_upstream=True`）；校验失败本身就是 ECH 未生效的报警。

**IP 解析与学习**

| 状态 | 结构 | 作用 |
| --- | --- | --- |
| 候选缓存 | `_ip_cache`，TTL 600s | Turnstile 要求一串请求命中同一 CF 边缘（同 ray），轮询 DNS 换 IP 会让 token 失效 |
| 学到的 IP | `_good_ip`，无 TTL | 跳过解析/测速/预检，直到真实请求连续失败 |
| 业务失败计数 | `_biz_fail`，连续 2 次剔除 | HEAD 通不代表 GET 通，必须在真实请求层纠错 |
| 冷却 | `_fail_until`，10s | 网络全断时避免每次刷新都白等 7~10s |
| 单飞锁 | `_ip_lock(host)` | 预热与首个请求同时到达时不重复查 DoH |

- **系统 DNS 兜底**：DoH 候选不足 2 个时，用 `socket.getaddrinfo` 补充候选（结果可能被污染，
  只作为额外候选参与后续测速/预检）；DoH 失败本身只记 debug。
- **排除本机地址**：候选会过滤 `listen_host` 与 `hosts_target`，防止 hosts 生效后系统 DNS
  返回本代理自身造成自我连接。
- **业务失败记账**：只有失败 IP == 当前 `_good_ip` 才计数；超时类错误不计数；流式提前退出
  成功/失败都不记。连续 2 次才剔除，并同时清 IP 缓存与同 host 会话。
- **冷却快速失败**：`_fail_until` 命中时 `_new` 直接抛 `RuntimeError`，不跑探测。

**GitHub 三源并行（无优先级，合并去重后统一测速）**

1. DoH 多端点并发（`multi=True`）；
2. meta API（24h 缓存；**失败也缓存 10 分钟**，否则 31 个子域首次都等超时；
   后台抓取预算 `_META_FETCH_BUDGET=6s`，主流程只等 1.5s + 0.3s）；
3. 内置段表（**同步计算**：纯内存 60 微秒，进线程池会被 GIL 饿死）。

- `_FASTLY_ONLY_HOSTS` / `_FASTLY_ONLY_SUFFIXES` 只能走 DoH：meta/段表的 140.82.x 与 Azure 段对它们回 301；
  两个例外必须留在三源：`render.githubusercontent.com`（140.82.x）、`copilot-proxy.githubusercontent.com`（Azure）。
- `_GITHUB_COPILOT_RANGES` 只发给 `_COPILOT_HOSTS`：那批 45~70ms 的 Azure IP 对 `github.com` 首页回 400。
- `_sample_cidr`：大段（前缀 ≤ /24）跳 /24 取 `.2`（旧实现只在第一个 /24 里找，永远够不到 `143.55.70.x`）；
  小段（/28）取前 N 个。
- 顺序是**先测速排序再按 `max_candidates` 截断**（否则 meta 的慢 IP 会把 45~70ms 的截掉）。
- `_rank_ips`：全部候选一次性并发（上限 32），总预算 `rank_timeout + 0.5s`，未完成按不可用排最后。
- meta 来源内部：先 DoH 解析 `api.github.com`（`want=2`），再用**系统 `ssl`**（非 utls 指纹）
  请求 `/meta`（8MB 上限、UA 为 `linuxdo-accelerator`）；因此 meta 失败也可能是解析失败。
- 内置段表每域名默认采样上限 24，按段均分；大段（前缀 ≤ /24）跳 /24 取 `.2`，小段取前 N 个。

**`open_tls`**

- 流程：解析 → `create_connection(tcp_connect_timeout=1.5)` → `wrap_socket(connect_timeout=3.0)` →
  握手成功后 `settimeout(read_timeout=60)`。
- **实现坑（最重要）**：`utls.set_ech_configs()` **返回新 context**、不改原对象。不接返回值 → ECH 静默失效，
  只发 GREASE，外层 SNI 仍是真实域名 → 被 RST。
- 两轮：第一轮用缓存 IP，全失败后清 `_ip_cache` 重解析再试（CF 边缘会轮换）。
- 握手失败必须显式 `raw.close()`（socket 不会自动关，否则每次漏一个句柄）。
- `ech_effective()`：utls 的 `ech_accepted()` 在本环境返回 None，改用**对端证书** CN/SAN 是否含真实 host 判断。

**HTTP/1.1（`_request_h1`，备胎）**：`Connection: close` 不复用、`accept-encoding: identity`；
chunked 与 Content-Length 双解析；`need=-1` 区分「没有 CL」与「CL: 0」（后者不能等连接关闭）；
解压 gzip / deflate（含 raw deflate 回退）/ brotli（未安装则透传），**解不开必须报错**（不能把半截压缩数据当 200）。

**资源上限**：响应头 1MB、响应体 64MB（`MAX_RESPONSE_BODY`），h1/h2、流式/非流式都检查；
h2 超限时会 reset 流并继续 ack 窗口，避免同一连接上的其他请求被流控卡死。

**HTTP/2 会话（`_H2Session`）**

- 并发模型：发起线程持 `_state_lock` 分配 stream 并登记 → 锁外等 Event；**唯一读线程**收帧分发；
  `_send_lock` 单独串行化 socket 写（避免帧字节交错）。
- `MAX_STREAMS=64`；`IDLE_TIMEOUT=3600s`（建会话 2~6s，120s 会把连接白扔）。
- 窗口：流 1MB / 连接 16MB（默认 64KB 在 200ms RTT 下只相当于约 320KB/s）。
- 压缩语义：h2 请求主动声明 `accept-encoding: gzip, deflate`；流式响应把压缩字节原样透传
  并保留 `content-encoding`，非流式响应解压后剔除该头；未知编码（如 zstd）原样透传。
- 发送侧：请求体按发送窗口切帧；窗口耗尽时锁外等 `WINDOW_UPDATE`（单次最多 5s），
  总超时抛 `TimeoutError`；发送失败会撤销登记并 reset 流，避免留下半个请求。
- 流式背压：读线程**收到不 ack**、数据入队；消费方取走后才由 `_ack_data` 归还窗口。
  队列可以无界，因为未确认数据受接收窗口约束。
- `_iter_body` 空闲超时防止 worker 永久阻塞；`TimeoutError` **不**计入业务失败（长轮询是故意的）。
- `_shutdown` 必须在读线程 `finally`：否则流式消费者的 `queue.get()` 永久卡住（worker 泄漏）。

**选 IP**

- 分数 = `TTFB + ref_kb / 吞吐`；`ref_kb` 分档：页面型 60KB（early_stop 300ms）、文件型 500KB（1000ms）。
- `_race_candidates`：并发上限 32、硬上限 `probe_timeout + 2.0`（整轮共享）、grace 0.4s；
  失败统计带阶段前缀（`connect:` / `probe:`），据此决定要不要跑 HEAD 兜底。
- 两个防坑：`kbps == 0`（无正文/样本过小）按 `_ASSUMED_MIN_KBPS=50` 折算，否则 301 空 body 会抢第一；
  `usable` 回调只在「量出吞吐」后才启动 grace 计时。
- `_probe`：Range 0-64KB 的 GET（不是 HEAD）；2xx/3xx/403/404/405 健康，**400/5xx 不健康**；
  样本 <1KB 视为不可测；取样 64KB 而非 16KB（否则常与响应头同批到达、算出假高吞吐）。
- Fastly-only 域名走 `_pick_fastly_only`：按 TCP 延迟序逐个试，只做 HEAD，跳过吞吐探测。
- `_fallback_pick`：吞吐测速全失败时并发 HEAD，**第一个成功就用**。
- HEAD 兜底跳过条件：≥90% 候选卡在 connect 层（`_all_connect_failed`）时跳过；
  第 1 轮候选数 > `probe_top_n` 时直接进第 2 轮，不跑 HEAD 兜底。

**ECH 缺失时的快速失败与空闲重置（2026-12-06）**

- `needs_ech(host)`：只看 `linux.do` / `idcflare.com` 两个后缀（`_ECH_REQUIRED_SUFFIXES`）。
  **不能**用「非 GitHub 非 Fastly」反推——jsDelivr 镜像也满足那个条件，但它明文可直连，
  误判会让 raw 镜像全部直接失败。
- ECH 为 `None` 且 `needs_ech` 为真时，`_new` 直接抛「未取得 ECH 配置」并**不进冷却**：
  这类域名的明文 SNI 必被 RST，探测只会白等两轮；下一次请求会重新取 ECH（否定缓存仅 60s）。
- `reset_learning()`：清空 `_good_ip` / `_ip_cache` / `_biz_fail` / `_fail_until` 并丢弃池内全部会话，
  由 proxy 在检测到长时间无访问后调用。

**`_new` 两轮建会话**

- 先试 `_good_ip`（`_try_learned`：只做 HEAD 存活检查；连接层失败**不重试**，预检失败重试 1 次）。
  ★ 失败时只清 `_good_ip` / `_biz_fail`，**保留 `_ip_cache`**（2026-12-09）：旧实现连候选一起清空，
  遇到「已学 IP 单次超时 + DoH 端点同时 RemoteDisconnected」就变成候选为空 → 直接 10s 冷却，
  实测 idcflare.com 一次就丢了 69 个 CSS/JS 请求；保留候选后第 1 轮还能用另两个 IP 重试。
- 第 2 轮清缓存重解析，并把**两轮候选合并去重**（DoH 轮询会换一批 IP），超过 32 就各取一半；
  `probe_timeout` 提到 4.0s（捞回 1.96~2.27s 的“TLS 通但 HTTP 慢”），第 1 轮试过的也重测。
  ★ 第 1 轮「候选为空（解析失败）」时**不清** `_ip_cache`，让第 2 轮命中旧候选。
- 全失败入 10s 冷却，只清 `_good_ip`、**保留 `_ip_cache`**；报错文案不写「共 N 个候选」
  （实际数量随域名变化，会误导）。冷却结束后若 DoH 仍不可用，还能用这批旧候选重试。
- `_spawn_bg_rank`：快速启动后后台再测剩余候选，显著更快（>1.25 倍）才更新 `_good_ip`，
  只在当前会话空闲回收后的**下一条**会话生效。
- 池：每 host 最多 4 条会话、按 inflight 最小选；取用时顺手回收 closed 或
  idle ≥ 3600s 且 inflight == 0 的会话；已达上限且全部满流时复用最空闲的一条，不排队新建。
  建会话走 per-host 单飞锁；`drop_host` 必须与学习记录一起清（否则池里旧会话绕过重学）。

**`request`**

- 默认走会话池；`port != 443` 走 `_request_oneshot`（不进池、不支持流式）。
- 最多重试 3 次；**超时不重试**（长轮询会把 60s 放大成 180s）但要丢弃会话；
  一次调用最多记 1 次业务失败（否则一次访问就连跳两格、直接剔除）。
- 流式成功不在 `request` 里记，成败由 `_iter_body` 回填。

**日志前缀（DEBUG，只进文件）**

| 前缀 | 含义 |
| --- | --- |
| `[learn]` | 学习记录 / 业务失败计数 / 剔除 |
| `[pick]` | 候选测速与排序 |
| `[probe]` | h2 预检结果 |
| `[perf]` | 解析 / 握手 / 测速的分段耗时 |
| `[sources]` | GitHub 三源贡献统计 |
| `[rank]` / `[bg-rank]` | 前台 / 后台测速排序 |
| `[fallback]` | HEAD 兜底 |
| `[stream]` | 流式传输 |
| `[new]` | 建会话入口与两轮流程 |
| `[pool]` | 会话池 |
| `[meta]` | meta API |
| `[tls]` / `[doh]` / `[dns]` / `[warm]` / `[h2]` | TLS / DoH / 系统 DNS / 预热 / h2 |
| `[idle]` | 长时间无访问后的重建（proxy 调用 transport/provider，只打 INFO） |
| `[hosts]` | hosts 标记块异常（乱序 / 不完整清理、读取失败） |

**命中类日志限频（2026-12-09）**：`[ech] 缓存命中`、`IP 缓存命中`、`[pool] … 直接复用` 三条
每条请求都会命中一次，实测合计占日志 34%（约 3.5 行/秒）；当时 2MB 日志约 20 分钟即被轮转
（现已提升到 5MB×5，见上表）。
现改为同一域名/键 **60s 内只记一条**（`config._log_ech_hit`、`transport._log_hit_later`），
排查需要时看首条即可；异常、重试、失败类日志**不限频**。

### 2.5 src/proxy.py — 本地 TLS 终结代理（核心调度层）

**职责**：监听 443、用本地证书终结 TLS、解析明文请求（h1/h2）、判定归属、选择上游方式、
回写响应（含流式与流控）。

**为什么必须终结 TLS**：CF 的 Turnstile 人机验证必须在**真实浏览器**里完成，
要让真浏览器完成它，就必须读到它的明文请求（路径 + cookie），而读明文只能本地终结。
四层 TCP 转发虽然简单，但过不了验证。

**三种上游路径（`_fetch_upstream`）**

| 条件 | 行为 |
| --- | --- |
| 非 raw 域名 | `_fetch_via_mirrors` 单次转发（含 ECH 并行预取） |
| raw + 含 `?token=` | **只直连**，绝不发给镜像（镜像访问不到私有仓库，且会把短期凭据外泄） |
| raw 无 token | `raw_direct_first=False` 镜像优先、全挂才直连；`True` 相反 |

- raw 直连：`_RAW_UNUSABLE_REDIRECTS` 含 301/302/303/307/308 与 5xx 视为不可用 → 换路；
  **304 豁免并透传**（条件请求的正常语义，说明该 IP 确实服务此 host）；4xx 保留真实语义。
  放弃流式响应时必须显式 `close()` 上游 body 迭代器，否则要等 GC 才 reset。
- `_fetch_upstream` 每次进入先调 `_maybe_reset_after_idle`：距上次访问超过 `idle_reset_seconds`（30 分钟，
  覆盖锁屏/休眠）就清 ECH 缓存与 transport 学习记录，避免「缓存正好过期 + 网络刚恢复」叠加。
- ECH 缺失且 `transport.needs_ech(host)` 为真时直接失败并提示（同名提示 60s 内只打一条），
  不再用明文 SNI 去撞 RST；`_prefetch` 也不再等 IP 解析（实测白等 1~3s）。
- `_rewrite_mirror`：`/<u>/<r>/<b>/<path>` → `/gh/<u>/<r>@<b>/<path>`；
  **已知局限**：分支名含 `/` 时无法区分分支与路径（raw URL 本身有歧义）。
- `_prefetch`：ECH 与 IP 解析并行（实测 ECH 600ms、解析 272ms），线程池 `max_workers=4`；
  解析结果最多等 **2.0s**（2026-12-07，原 8.0s）、超时后后台继续并写缓存；总耗时 >50ms 才记日志。
  解析结果只是「顺手填缓存」，失败由 `transport.request` 自己报错。

**HTTP/1.1 服务端**

- 头部用 `latin-1` 解码（HTTP 头是字节语义，避免非 UTF-8 字节炸掉整条连接），`MAX_HEADER=64KB` 硬上限。
- body：chunked 严格解析（非法长度直接报错，**不能 break**——静默丢字节会让 keep-alive 下一请求错位；
  结束块后的 trailer 必须吃干净）；`Content-Length` 非法/负数直接拒绝连接；上限 `MAX_H1_BODY=16MB`。
- `keep_alive`：HTTP/1.1 默认保持、HTTP/1.0 默认关闭（默认值相反，极易踩坑）。
- 回写时剔除逐跳头并**重算 Content-Length**（body 可能被改写）；响应头用 latin-1 +
  `errors='replace'` 回写，非 latin-1 字节（如中文 Location）会变成 `?` 但不断连接。
- 未知 host 返回 421 后断开；转发失败不造响应，直接断 TCP（浏览器显示自己的错误页）；
  h1 转发走非流式路径（响应一次性回写）。

**HTTP/2 服务端（浏览器 → 本地）**

- 为什么支持 h2：h1 同域最多 6 条连接，一个页面几百个资源要排 17 轮，光排队就 3s+。
- **三线程模型**：
  - 读线程（连接所在线程）：收帧、组装请求、提交任务；
  - 弹性 daemon 线程池（按域名族分池）：转发并回写；
  - 单写线程 `h2-writer`：从队列取帧按序 `sendall`。
- 关键不变量：**帧必须在 `state_lock` 内入队**（保证发送顺序），但 `sendall` 不在锁内
  （客户端读得慢时会阻塞，而读线程也要那把锁 → 连 WINDOW_UPDATE 都读不进来）。
- 发送流控：窗口不足时**在锁内 clear、锁外等待**（持锁等会死锁）；
  响应体总时限 120s、流式 300s（客户端卡死不能永久占住 worker）。
- 一次把可用窗口发完再入队一次（早期每帧一次 `sendall`，系统调用被放大一个量级）。
- 上游没有任何响应时 **reset 流**而不是自造 502 页面：让浏览器显示自己的「无法访问此网站」，
  页面上不留代理痕迹；只有「域名未接管 → 421」「内部错误 → 500」两种情况自造响应。
- 未知 host 共用一个 `(other)` 兜底池（上限 8），避免每个伪造域名新建一池线程。
- 本地接收窗口同样放大到流 1MB / 连接 16MB；浏览器→代理方向是「立即 ack + 内存攒 body」，
  与上游侧「收到不 ack、消费后归还」相反，内存安全靠 `MAX_H2_BODY=16MB` 兜底。
- 流式回写会透传上游 `Content-Length` 让浏览器显示进度；非流式且 body 为空时直接发
  END_STREAM 的 HEADERS 帧。
- 请求体超过 `MAX_H2_BODY` 时丢弃流并 reset，但仍 ack 已收字节释放窗口。
- 流式发送失败/超时/客户端断开时在 `finally` 里 reset 流（不能只发 END，否则浏览器会把
  截断内容当完整响应）；`_send_body` 的 120s 发送超时也会在 `state_lock` 内 reset 并唤醒写线程
  （2026-12-09 起两条路径对称）。
- 本地 h2 空闲读超时（`read_timeout=60s`）只 `continue` 等，不拆连接。
- `serve()` 内部再 `instance.acquire()` 兜底，`main.py start` 不经过 toggle 也能挡住第二个实例。

**_DaemonPool（为什么不用 ThreadPoolExecutor）**

- 后者工作线程是 **non-daemon**，解释器退出会 join，而任务要等上游（最长 60s）→ 表现为“关不掉”。
- 弹性：`workers` 是**上限**而非常驻数；空闲 60s 回收，只留 1 个接单；
  扩容条件是「队列积压 > 空闲线程数」，而不是「空闲线程为 0」。
- 池按域名族区分：默认上限 64；仅 `github.com`、`githubusercontent.com`、
  `githubassets.com` 三个后缀为 16（链路慢）；未知 host 共用 `(other)` 池，上限 8。
  64 的由来：首屏瞬时 300+ 请求、其中约 30 个阻塞在等建会话锁，固定 32 会把单请求拖到 4.3s。

**启动预热**

- `_WARM_HOSTS` 8 个：`linux.do`、`github.com`、`idcflare.com`、`github.githubassets.com`、
  `avatars.githubusercontent.com`、`camo.githubusercontent.com`、`api.github.com`、
  `collector.github.com`；预热并发上限 3，每个域名内部第一轮并发探测 15 个候选
  （`probe_top_n`，探测并发上限 32）。
- 只预热“每次开页面必定被请求”的域名，其余按需学习（全量 49 个要几分钟）。
- `linux.do` 预热**同步等握手完成**（`warm(wait=True)`）才放行打开浏览器，
  否则首屏会和预热抢同一批 DoH/TLS 资源；`wait_home_warmed(timeout=5)` 到期也照常打开。

**serve / 退出**

- 证书：写 `fullchain.crt`（叶子 + 根）再 `load_cert_chain`，Schannel 要求把链一并发下来。
- ALPN `['h2', 'http/1.1']`；监听通配地址（`0.0.0.0`/`::`）会告警（无认证代理暴露到局域网）。
- `accept` 设 0.5s 超时：Windows 没有 EINTR，阻塞中的 `accept()` 不会被 Ctrl+C 打断。
- 用 `SetConsoleCtrlHandler` 捕获 Ctrl+C / 关窗 / 注销 / 关机；`on_close` 必须**在 handler 内同步执行完
  再关 socket**，因为 `CTRL_CLOSE_EVENT` 之后 Windows 会立即杀进程，主线程来不及跑 `finally`。
- `register_ctrl_handler` 用列表持有 ctypes 回调引用，否则被 GC 后是野指针；注册失败只记
  debug，并回退到 `KeyboardInterrupt` 兜底退出。handler 返回 True 阻止系统默认强杀，
  为清理争取时间。

**日志与错误文案**

- 请求行固定列宽，总宽 72 与 `notice.banner` 共享右边界；5xx 用 WARNING 级别。
- 流式响应先显示 `0 B`，传完补一行 `↳ 实际传输 …`。
- `_short_error` 只给用户「域名解析失败 / 连接超时 / 连接被中断 / 暂时无法连接 / 安全连接失败 / 网络错误」，
  **不出现类名与实现术语**；完整异常只进文件。
- 其它细节：h2 伪头 `:authority` 优先、无则回退 `host` 头；h1 无冒号头行静默丢弃、版本缺省
  HTTP/1.1；镜像索引越界时锁在最后一个镜像；`[perf]` 在排队 depth 为 10 的倍数或单任务
  ≥5s 时打点。

### 2.6 src/ca.py — 本地 CA 与系统信任库

**职责**：生成本机私有根 CA 与域名叶子证书；用 `certutil` 安装/卸载/查询系统信任。

**证书结构**：根 CA（自签、`VALID_DAYS=3650`、装进「受信任的根证书颁发机构」）→
服务器证书（CN = 配置里第一个域名，SAN 含全部接管域名 + 每域名的 `*.域名` 通配 + 监听 IP）。

**接口**

| 接口 | 行为 |
| --- | --- |
| `ensure_ca(cert_dir)` | 有则复用（PEM 可解析即算有效），损坏则重建并删除 `.server-domains` 指纹 |
| `ensure_server_cert(cert_dir, domains, listen_ip)` | 域名集合指纹 `.server-domains` 未变则复用；变了才重签 |
| `ca_fingerprint(cert_dir)` | 返回 SHA-256 指纹，供用户人工核对 |
| `is_ca_trusted(cert_dir)` | `certutil -store Root <sha1>`，**看输出里是否出现指纹**，不看退出码 |
| `install_ca` / `uninstall_ca` | `certutil -addstore -f Root` / `-delstore Root <sha1>`，已装/未装均视为成功 |

**实现要点**

- `listen_ip` 不是合法 IP 时跳过 IP SAN 并记 debug；用 IP 直接访问会证书不匹配。
- 私钥用 EC P-256、PKCS8、**不加密**：程序需无人值守读取，加密等于把密码再存一份明文；
  真正防护是「只放本机用户目录 + 不外传」。
- 根 CA 扩展：`BasicConstraints(ca=True, path_length=0)` 只能签叶子；
  `KeyUsage` 仅开 `key_cert_sign` / `crl_sign` / `digital_signature`；
  叶子证书 `ca=False` + `ExtendedKeyUsage(SERVER_AUTH)`。
- 生效时间从「当前 UTC - 1 天」开始，避免用户时钟偏慢被判「尚未生效」。
- `cryptography` 延迟到函数内导入：其二进制约 9.44MB、首次导入约 0.2s，
  而启动主流程与 `--status` 都不签发证书。
- 用 SHA-1 指纹只作为**证书库索引键**（Windows thumbprint 就是 SHA-1），
  签名本身是 SHA-256。`is_ca_trusted` / `ca_fingerprint` 内部都会 `ensure_ca`：
  只读查询也可能生成根 CA 与私钥，`--status` 首次运行会落盘证书。
- `certutil` 调用带 `CREATE_NO_WINDOW`（0x08000000），避免父进程无控制台时弹黑窗；超时 30s。

**常见坑**

- `certutil -store Root <不存在指纹>` 实测仍返回 0，甚至列出别的证书 → 判定必须匹配输出内容。
- CA 重建后若不删 `.server-domains`，会复用旧叶子证书 → 新 CA 配旧证书，浏览器报「证书无效」；
  删除指纹失败时代码只记 debug 并继续。
- 证书必须持久化：每次启动重新生成会导致系统信任库里的旧 CA 对不上。

### 2.7 src/hosts.py — hosts 接管与还原

**职责**：只在 `hosts` 里维护一个「BEGIN/END 标记块」，把接管域名指向本机监听地址。

**接口**：`apply(domains, ip)` / `revert()` / `describe(verbose)` / `has_block()` / `current_block()` / `strip_block()`。

**实现要点**

- 标记块：`# >>> LinuxDo加速器 BEGIN >>>` … `# <<< LinuxDo加速器 END <<<`，清理只删这一段，
  不动用户和其它软件写的条目，因此**不需要备份整个 hosts**（备份反而会过期）。
- 幂等：`apply` 先 `strip_block` 再写入，重复执行不叠加；写前去掉尾部空行，避免开关多次后空行累积。
- 原子写：先写同目录 `hosts.linuxdo-tmp`，`flush` + `os.fsync` 后 `os.replace`。
  hosts 是先截断再写的，一旦中途崩溃/断电会导致整机 DNS 失效，`os.replace` 保证只有「旧」或「新」两种状态。
- `os.replace` 失败重试 **3 次**（间隔 0.2s）：实测 12/8 两次 WinError 5 导致 hosts 残留近两小时；
  仍失败则清理 tmp 并抛出，错误信息提示「可能被安全软件或其他程序占用」。
- 读取失败（被锁 / ACL 异常）时 `apply`/`revert` **直接返回错误**，不当成「无旧块」覆写
  （否则会丢掉用户原有内容）；`has_block` 降级为 False 并记 warning，`describe` 返回读取失败提示。
- 编码用 `utf-8` + `surrogateescape` 往返，避免把本地代码页写的中文注释替换成 `�` 而永久损坏。
  非 Windows 平台走 `/etc/hosts`；Windows 路径取 `%SystemRoot%`，不硬编码 `C:\Windows`。
- `revert`：**任一标记存在**（BEGIN 或 END）即视为残留；`strip_block` 负责处理四种形态：
  完整有序、乱序（END 在 BEGIN 前，删区间 [j, i]）、只剩 BEGIN（截掉其后）。
  只剩 END 时无法安全区分用户内容，`strip_block` 保留原样，`revert` 检测到「无可清理内容」
  时**不写文件**、直接报失败提示手工检查（不再谎报「没有记录」）。
- `describe(verbose=False)` 只报条数：接管 49 个域名，全列会把 `status` 里更有用的字段淹掉；
  `hosts show` 传 `verbose=True`。

**标记块异常形态的处理（2026-12-09）**：

- `has_block()`：BEGIN 或 END **任一**存在即 True（“痕迹”语义，用于 toggle 判 dirty）；
- `current_block()`：只有两个标记都存在且 `BEGIN < END` 时才返回内容，否则 `[]`（“完整块”语义）；
- `strip_block()`：完整块删 `[i, j]`；乱序删 `[j, i]`（含两个标记与夹在中间的原接管条目）；
  只剩 `BEGIN` 时截掉其后全部（块总追加在末尾）；只剩 `END` 时保留原样，
  由 `revert` 的写后复核报失败并提示手工检查（宁可漏删不误伤）；
- 乱序/不完整的清理会打 `log.warning`，提醒 hosts 被人手工改过。

### 2.8 src/instance.py — 单实例与控制通道

**职责**：保证同一时间只有一个实例，并且任何时刻都能通知它优雅退出。

**两道机制**

| 机制 | 解决的问题 | 实现 |
| --- | --- | --- |
| 命名互斥体 | 是否已有实例（无竞态） | `CreateMutexW('Local\\LinuxDoAcceleratorInstance')`，`GetLastError()==183` 即已存在；进程退出（含强杀）内核自动释放 |
| 控制端口 + 令牌 | 让已有实例退出/置顶，并用于身份探测 | TCP `127.0.0.1:47823`：`ping <token>` → `pong`、`stop <token>` → `bye`、`focus <token>` → `ok` |

**接口**：`acquire()` / `takeover(cfg)` / `is_running(cfg)` / `send_stop(cfg)` /
`request_focus(cfg)` / `serve_control(cfg, on_stop)` / `control_port(cfg)` / `cleanup_files()`。

**实现要点**

- 互斥体名用 `Local\` 前缀 = 每登录会话一个实例；但 hosts 是系统级共享文件，多用户机器上
  A 用户退出会删掉 B 用户正在使用的接管块。
- 互斥体创建失败或非 Windows 时 `acquire()` 降级返回 True，单实例保护会静默失效（双实例可并存）。
- 令牌由「用户名 + 固定盐」经 SHA-256 派生前 32 位（`_derive_token`），**不落盘**：
  发指令与验指令两端用同一算法即可对上。取舍：本机同用户程序也能算出，但「停止加速器」
  不是提权操作，危害有限，换来少一个磁盘文件。
- 必须同时匹配指令名与令牌才执行，防止本机其它程序误发。
- `send_stop` 必须等到对端回 `bye` 才算受理（端口可能被别的程序占着，或对端卡住）。
- `is_running` 发 `ping <token>` 并等 `pong`，不再只看「端口能连上」：47823 被其它程序
  占用时不会被误判成「加速器在运行」（旧版本实例不支持 ping，升级后会被判为未运行）。
- `takeover` 在旧实例可能仍在启动中时，用**时间预算 2s** 等控制端口就绪（`is_running` 带 1s
  握手超时，固定次数会被放大），再发 stop，然后最多等 5s 确认旧实例退出，最后再 `acquire()`。
- `_focus_console`：先 `ShowWindow(SW_RESTORE)`（对最小化窗口几乎必定成功），
  再尝试 `SetForegroundWindow`（可能被前台锁定拒绝）；被拒仍返回 True，因为窗口已回屏幕。
- 控制端口监听设 `SO_REUSEADDR`，避免上一实例刚退出的 TIME_WAIT 导致快速重启 bind 失败。
- 控制线程 `daemon=True`，不阻止进程退出。

**已统一（2026-12-09）**：模块 docstring 已改为「端口不再落盘；固定端口被占时退到随机端口，
此时外部无法得知，只能关窗口 / 任务管理器结束」，与 `serve_control()` 的回退分支一致。

### 2.9 src/elevate.py — 管理员检测与自我提权

**职责**：检测管理员权限；无权限时通过 `ShellExecuteW('runas')` 重启一份提权实例，当前进程退出。

**实现要点**

- `is_admin()` 调用失败（非 Windows / 被安全软件拦）一律当「无权限」：宁可多弹一次 UAC，
  也不要误判有权限后在改 hosts / 装证书时静默失败。
- 打包（`sys.frozen`）时重启自身 exe；源码运行时必须换成 `pythonw.exe`，
  否则 `ShellExecuteW('runas')` 拉起 `python.exe` 时 Windows 会**额外分配一个控制台窗口**，
  `--quiet` 也关不掉。
- 源码模式还要向上找 `main.py`（`_entry_script`）：`elevate.py` 在 `src/` 下，
  直接用 `__file__` 父目录会指向不存在的 `src/main.py`，提权会静默失败。
- `ShellExecuteW` 只接受一条命令行字符串，所以自己拼参数并给含空格的项加引号；
  返回值 `<= 32` 视为失败（5=拒绝访问，1223=用户取消）。
- 源码模式优先 `pythonw.exe`；找不到时退回 `python.exe`，提权会多弹一个控制台窗口
  （罕见环境的旧缺陷复发）。

### 2.10 src/notice.py — 弹窗与控制台

**职责**：用户可见提示。有控制台就写控制台，无控制台或需要强提示时弹系统消息框。

**接口**：`has_console()` / `is_dev_run()` / `ensure_console()` / `banner(stream)` /
`info/error/warn` / `set_quiet()` / `disable_popups()` / `set_console_title()`。

**实现要点**

- **不靠 `sys.stdout` 判断有无控制台**（它受 `--windowed`、`_ensure_stdio`、debugpy 多重影响，
  已因「猜 stdout」出过三次问题），改用 `GetConsoleWindow()` 这个 OS 事实。
- 三级场景：源码运行 = 开发场景；打包 + 有控制台（cmd 里跑 exe）= 开发场景；
  打包 + 无控制台（双击 exe）= 需要自建控制台。
- 「按需建窗」：全程无窗口，只在**已提权**且真要跑代理时才 `AllocConsole()`，
  于是用户只看到一个控制台（否则双击会先闪一个非管理员窗口、UAC 后再来一个）。
- 自建窗口要 `_disable_quick_edit()`：**快速编辑**一旦被拖选，`WriteConsole` 全部冻结、
  日志停摆。关 QE 的同时必须清 `ENABLE_MOUSE_INPUT`，否则滚轮事件被 conhost 丢进输入缓冲区
  而本程序不读输入 → **滚轮失效、日志翻不动**。设置输入模式要开 `CONIN$` 句柄
  （QE 是输入模式位，对输出句柄设置无效）。
- 复用 cmd / Windows Terminal 时**故意不碰** QE 与鼠标模式：调试场景需要框选复制日志。
- `banner()` 宽 72 列与 proxy 请求行共享右边界（时间戳 10 + 请求行 62），改一边要同步另一边；
  标题行 = 「LinuxDo 加速器」+ 空格 + 「vX.Y.Z」（版本号用 ANSI 暗色，视觉上更小），
  整行按显示宽度居中（中文占 2 列）；ANSI 只在 `_enable_vt_mode()` 成功时使用，
  版本读取失败时由 `app_version()` 回退为初始版本 `0.1.0`。
- `info` 用 `MessageBoxTimeoutW` 3 秒自动消失；`error` / `warn` 不设超时，必须用户确认。
  弹窗内容进日志时用 `_one_line` 压成一行，避免打乱控制台结构。
- `MessageBoxTimeoutW` 缺失或调用失败时回退普通 `MessageBoxW`（无超时）：`info` 的 3 秒
  自动消失会退化为需用户手动点掉。
- `ensure_console` 成功后设置 UTF-8 代码页，并把 `sys.stdout` / `sys.stderr` 接到 `CONOUT$`；
  此后进程内 `print` 都进新窗口。

### 2.11 src/toggle.py — 双击开关编排

**职责**：无参数运行时的决策与主流程（开启 / 停止 / 卸载 / 状态）。

**不保存开关状态，只观察真实环境**：`instance.is_running()`（`ping`/`pong` 握手）+ `hosts.has_block()`。
好处：即使上次被任务管理器强杀，再双击也能自动恢复干净。

| 条件 | 动作 |
| --- | --- |
| 已有实例在跑 | **把它的窗口提到前台，不关闭**（刻意不弹窗）；置顶失败（`--quiet`/pythonw）只记日志 |
| 没有实例但 hosts 有残留 | `stop(need_admin=True)` 清理残留 |
| 非管理员 + 开发场景（源码运行 / cmd 里跑 exe） | 提权重启子进程并传 `--quiet`，父进程 `_tail_and_wait` 转发子进程日志 |
| 非管理员 + 双击 exe | 提权重启，由子进程自己 `AllocConsole` 开唯一窗口 |
| 已是管理员 | `start(cfg)` |

**`start()` 七步里程碑**：环境 → 控制台 → 单实例锁 → 根证书 → hosts → 控制端口 → 监听就绪。
第 1 步之后调 `config.log_snapshot(cfg)` 记参数快照。

- 单实例锁必须在动 hosts / 证书**之前**抢。
- `serve_control` 失败就**取消启动**：否则会变成停不掉的僵尸实例。
- 就绪后开浏览器放**后台线程**（`os.startfile` 会被安全软件 hook 或弹“选择应用”对话框，不能堵住 accept）；
  先用 `wait_home_warmed(5s)` 等默认首页预热。
- `proxy.serve(on_close=_cleanup)`：点窗口 X 时靠它同步还原 hosts。
- 端口占用（WinError 10013 / errno 13/98）给出「Steam++ / Watt Toolkit」的具名提示。
- 失败提示按原因分类：`hosts` 权限不足 → 提示提权；被占用/残留 → 提示关闭安全软件或手工检查
  （避免让用户反复 UAC 却解决不了问题）。
- 控制通道 stop 用 `os._exit(0)` 硬退出：先 `_cleanup()` 再退出，保证清理恰好执行一次。
- `serve_control` 失败时先 `_cleanup()` 还原第 5 步已写入的 hosts，再报错返回。
- 打开浏览器三级降级：`os.startfile` → `webbrowser.open` → 控制台警告手动访问。

**`stop()`**：3 步里程碑（通知实例 → 等待退出 → 还原 hosts）：`send_stop` → 时间预算 5s 等对端退出
（`is_running` 带 1s 握手超时，不能用固定次数）→ hosts 仍有块则兜底还原
（需要管理员时自我提权）→ 若实例仍在跑则 `warn`「设置已恢复，但后台程序仍在运行」。

**`uninstall()`**：先提权 → `stop(quiet=True)`（不检查返回值，证书必须删）→ `ca.uninstall_ca`。

**`_tail_and_wait()`**：开发场景下提权子进程的 stdout 回不到当前终端，父进程 tail 日志文件：
- 二进制读 + 按 `b'\n'` 切分（文本模式的 `tell()` 不等于字节偏移，多字节字符可能跨缓冲破损）；
- 只输出完整行；日志轮转（`tell() > size`）时重读；
- 每 1s 最多探测一次存活（`is_running` 带 1s 握手超时，实际约 1~3s；探测要建 TCP，日志刷屏时每圈都探会拖垮 CPU）；
  就绪过又连续 2s 连不上 → 结束；从未就绪且超过 30s → 视为启动失败；
- Ctrl+C 或终端关闭 → `send_stop`，不留孤儿实例。

**`show_status()`**：有控制台直接多行 `print`（`notice.info` 会把多行压成一行），无控制台才弹窗。

### 2.12 src/cli.py — 命令行入口

**子命令**

| 命令 | 参数 | 用途 |
| --- | --- | --- |
| `fetch` | `url`、`--save`、`--preview`（默认 1200） | 不经浏览器直接验证隧道；退出码 0 = 2xx/3xx，1 = 4xx/5xx |
| `resolve` | `[domains...]` | 查 HTTPS RR 并逐条打印 ECHConfig |
| `ech` | `[domains...]`、`--clear` | 查看缓存来源与配置摘要（缓存只在内存，`--clear` 提示无需清理） |
| `ca` | `--install` | 生成/查看根 CA 与 SHA-256 指纹，可装入信任库 |
| `hosts` | `on` / `off` / `show` | `show` 展开全部条目 |
| `start` | `--host`、`--port` | 起代理，不碰 hosts（调试） |
| `status` | — | 打印内置配置与环境状态 |

**全局流程（`_run`）**

1. `setup_logging(verbose)` → 打首条 INFO `启动 vX.Y.Z（exe/源码，Python x.y.z）` → `config.cleanup_stale_mei()`（清 onefile 残留）
2. `--quiet` → `notice.set_quiet()`（提权子进程）
3. `notice.has_console()` 为真 → `disable_popups()`：有控制台就绝不弹窗抢焦点
4. 有子命令走 `a.func(a)`；否则 `toggle`（`--uninstall` / `--stop` / `--status` / 默认开关）

- 全局 `-v/--verbose` 把控制台日志降到 DEBUG，所有子命令与双击模式可用。
- `fetch` 容忍省略协议（自动补 `https://`）；非 https 打印提示并返回 2。
- `hosts on/off` 失败时只在原因含「权限」才提示提权；被占用/残留时提权没用（避免误导）。
- `resolve` 不传域名时诊断全部 `proxy_domains`（开头先提示数量；49 个域名串行查询较慢）。
- `--status`（toggle）只给 5 行摘要/弹窗；`status` 子命令输出完整配置与环境。

**中文界面**

- `add_help=False` + 手动 `-h`；直接改 `ap._positionals.title` / `_optionals.title` 把 argparse 的
  英文 section 标题换成「子命令」「参数」「选项」。
- `_CNHelpFormatter`：`usage: ` → 「用法: 」；跳过 subparsers 那行只有 `{a,b,c}` 的占位行。
- `_CNArgumentParser.error()`：用替换表把常见英文错误盖成中文，未匹配的保留英文（总比报不出来强）。
- `--quiet` 用 `argparse.SUPPRESS` 不出现在帮助里。

**cmd_start 的额外约束**

- 4 步里程碑：环境 → 单实例锁 → 控制端口 → 监听就绪。
- 必须建立控制通道后才 `proxy.serve`；`_on_stop` 显式 `cleanup_files()` + `os._exit(0)`，
  因为 `os._exit` 会跳过所有 `finally`。
- 端口占用时提示 Steam++ / Watt Toolkit，并可 `start --port 8443` 先验证链路。
- `cmd_start` 先 `instance.takeover(cfg)`：已有实例会被 stop；旧实例退出时 `on_stop`
  会还原 hosts，而 `cmd_start` 本身不写 hosts。因此对已开启实例执行 `start` 的净效果是
  「关闭加速 + 新实例占用 443」，与「只起代理、不碰 hosts」的直觉不同。

**main()**：`_ensure_stdio()`（打包后 stdout/stderr 为 None 时兜底到 devnull）、
`KeyboardInterrupt` → 130、`finally: config.drain_console()`（不 drain 会丢掉最后几行）。

---

## 3. 关键设计取舍

每一条都是有意为之，改动前先看对应模块章节的实测依据。

| 取舍 | 选择 | 代价 / 不选的理由 |
| --- | --- | --- |
| hosts vs 系统代理 | 只改 hosts | 影响面最小、退出好还原；系统代理一旦没还原就全机断网 |
| 本地终结 TLS | 必须解密再加密 | 四层转发无法让真浏览器完成 Turnstile；读不到明文路径 |
| 私有 CA | 自签 + 装系统信任 | 只有 CF 持有真实证书；私钥不加密（无人值守启动），保护靠「只放本机用户目录」 |
| utls 而非 stdlib ssl | BoringSSL | 只有它实现 ECH；CPython 3.12 的 `ssl` 不支持 |
| 配置全内置 | 无配置文件 | 满足「除日志与证书外不生成文件」；代价是用户不能调参，改参数必须改代码并重新打包 |
| ECH 缓存只在内存 | 不落盘 | 同上；代价是每次启动重查（每域名 0.2~0.7s，常驻只付一次） |
| 否定缓存 | 域名缓存「无 ECH」60s | 太短会把 DoH 打到限流；太长会让端点短故障变成长时间瘫痪（曾因 600s 导致锁屏后 10 分钟不可用） |
| 控制令牌不落盘 | 用户名 + 固定盐派生 | 少一个文件；同用户程序理论上能算出并停止加速器（危害有限，不是提权） |
| 固定控制端口 47823 | 回退随机端口但不落盘 | 代价：回退后的实例不能被 `--stop` 停止、双击也无法置顶；好处是固定端口被别人占用时仍能用上加速 |
| 双击时不信任任何状态文件 | 只看控制端口 + hosts | 强杀后状态文件不可信；观察真实环境能做到“再双击一次就恢复干净” |
| h2 无响应时 reset 而不造 502 | 交给浏览器自己的错误页 | 页面上不留代理痕迹；且自造页面会把“上游不可达”伪装成“代理正常返回” |
| 上游证书校验开启 | `verify_upstream=True` | 与参考项目相反；代价是 ECH 未生效时会直接失败（但这正是需要的报警） |
| 探测 15 + 32 候选 | 而不是只测前 5 | GFW 会劫持一批 IP（TCP 能过、ClientHello 被丢），它们延迟反而更低，会把名额占满 |
| TCP / TLS 超时拆分 | 1.5s / 3.0s | 失败候选多数卡在 TCP 建连（实测中位 215ms、P99 1.3s）；TLS 有 3.3% 的成功握手需 >1.5s（最大 6.6s），合并成一个值会误杀慢但可用的 IP |
| 超时不重试 | 只重试连接类错误 | Discourse 长轮询故意挂 60s，重试 3 次就是 180s |
| 日志「不丢比文件小重要」 | 轮转失败继续写 | 文件会超 5MB；否则 Windows 上任何一个外部句柄都会让日志静默停掉 |
| 版本号单一来源 | `pyproject.toml`；源码读 pyproject、exe 读版本资源 | 避免三处手动同步；打包时 spec 写 `version_info.txt` |

---

## 4. 已知缺口与不一致

以下均已在阅读代码时确认，非推测。标注「不一致」的项建议优先修，因为它们会误导后续维护者。

### 4.1 文档与实现不一致

1. ~~**instance 三处描述冲突**~~（已修复 2026-12-09）：模块 docstring 已改为「端口不再落盘；固定端口被占时退到随机端口，此时外部无法得知，只能关窗口 / 任务管理器结束」，与 `serve_control()` 一致；行为取舍已在 docstring 说明。
2. ~~**`is_running()` 不验证对端身份**~~（已修复 2026-12-09）：改为发送 `ping <token>` 并等 `pong`；
   端口被其它程序占用（不应答/应答错）时判为未运行。旧版本实例（无 ping）升级后会被判为未运行，
   双击会遇端口冲突——一次性升级代价。
3. ~~**已删除的文件仍被提及**~~（已修复 2026-12-09）：`cli.cmd_start`、`proxy.serve` 的注释已改为「历史 control.token / control.port 已不落盘」；`instance` 里保留的两处是历史说明，刻意保留。
4. ~~**`proxy.py` 预热注释过期**~~（已修复 2026-12-09）：已改为「每域名并发探测 `probe_top_n`（当前 15）个候选，3 × 15 = 45 条 TLS」。
5. ~~**`config.py` 的 raw 相关注释互相矛盾**~~（已修复 2026-12-09）：已与 `raw_direct_first` 的实测结论对齐（明文 SNI 能通，瓶颈是吞吐；默认镜像优先、直连兜底）。
6. ~~**DoH 查询失败被当成「无 ECH」**~~（已修复 2026-12-06）：`doh.https_record` 不再吞异常，
   失败会抛给 `EchProvider`，不再写否定缓存，并且才会触发第③级备用域名回退。详见 §2.1 / §6。
7. ~~**`serve_control` 失败不还原 hosts**~~（已修复 2026-12-09）：第 6 步失败时先调 `_cleanup()`
   还原 hosts、再报错返回；证书保留（下次启动复用，避免重复 UAC）。
8. ~~**`_send_body` 超时后流悬挂**~~（已修复 2026-12-09）：超时改为在 `state_lock` 内
   `reset_stream` + `_queue_locked()`，与流式路径 `_send_stream` 的 `finally` 对称。
9. ~~**`has_block` 与 `current_block` 判据不一致**~~（已修复 2026-12-09）：语义已明确区分——
   `has_block` 是「痕迹」（任一标记即 True），`current_block` 是「完整块」（要求有序）；
   `strip_block` 能处理完整/乱序/不完整三种形态，`revert` 写后复核。
10. ~~**`resolve` 不传域名零输出**~~（已修复 2026-12-09）：不传时诊断全部 `proxy_domains`，
    并在开头提示数量（49 个域名串行查询，耗时较长）。

### 4.2 工程与交付

11. **零自动化测试 / 无 CI**：`doh` 报文解析、`ech` 配置解析、`config.matches`、`hosts` 标记块、
   `proxy._rewrite_mirror` 全是纯逻辑，目前只能手工回归。
12. **ruff 未入 dev 依赖**：`pyproject.toml` 已配 `select` / `line-length`，但只能用 `uvx` 跑，容易被跳过。
13. **提交信息无信息量**：`git log` 全是「更新」，回溯意图只能读 diff 与注释。

### 4.3 已知功能局限（代码注释已声明）

14. `raw` 镜像重写在**分支名含 `/`** 时无法正确解析（raw URL 本身有歧义，如 `feature/xxx`）。
15. ~~`hosts.strip_block` 不校验 `BEGIN` 在 `END` 之前~~（已修复 2026-12-09）：乱序时删 `[j, i]` 区间，
    不再产生「内容重复 + 标记残留」。
16. `_request_oneshot`（非 443 端口）**不支持流式**，`stream=True` 拿到的迭代器会立即失效。
17. 默认策略下 `raw` 走镜像，私有 token 链接强制直连（刻意牺牲镜像速度换凭据安全）。

### 4.4 环境依赖（程序侧未主动检测）

18. 443 被 Steam++ / Watt Toolkit 占用、浏览器开启「安全 DNS」绕过 hosts、Firefox 需手动导入 CA——
    目前只在 README 与启动日志提示。

---

## 5. 迭代计划

### P0 先把文档与事实对齐，再动代码

- [x] 修正 §4.1 中已完成的 11 项（2026-12-06 ~ 12-09）：instance 端口策略、`is_running`
  身份校验、已删除文件注释、预热注释、raw 注释、DoH 否定缓存、`serve_control` 回滚 hosts、
  `_send_body` 超时、`resolve` 默认域名、`has_block` 判据与乱序清理。
- [x] `git ls-files` 确认 `agents.md` / `plan.md` 已纳入跟踪（仓库记录名为小写 `agents.md`，Windows 上即 `AGENTS.md`）。
- [ ] `ruff` 加入 `[dependency-groups].dev`，使 `uv run ruff check .` 可离线执行。
- **验收**：`grep -rn 'control.token\|control.port' src/ README.md` 命中只剩说明性文字；
  `uv run ruff check .` 无错误；`git status` 干净。

### P1 最小可测面（只测纯函数）

- [ ] `tests/` + pytest：
  - `doh.build_query` / `parse_records` / `parse_https` 往返；ECH 空值 → `None` 语义
  - `ech.parse_best` 对合法/截断/未知版本的输入
  - `config.matches` 对 `notlinux.do` 之类误匹配的防护；`hosts_target` 对 `0.0.0.0` 的处理
  - `hosts.apply/strip_block` 幂等（写临时文件，不碰真实 hosts）
  - `proxy._rewrite_mirror` 公开/私有链接分流、分支名含斜杠的行为固化（作为已知局限的真实记录）
  - `transport._sample_cidr` 的跳 /24 采样（用固定网段断言）
- **验收**：`uv run pytest -q` 全绿；无网络请求、无系统目录写入。

### P2 失败场景前置检测

- [ ] 启动前检测 443 占用并报出具名进程；启动前提示浏览器 DoH 开关。
- [ ] Firefox 证书导入路径给出可执行指引。
- **验收**：人为占用 443 后启动，提示能直接定位到「谁在占用」。

### P3 交付可维护性

- [x] `version_info.txt` 与 `pyproject.toml` 版本号同源（已实现：`LinuxDo加速器.spec` 打包时自动同步，
  运行时 `config.app_version()` 源码读 pyproject、exe 读自身版本资源）。
- [ ] 最小 changelog（Conventional Commits 中文适配）替代「更新」式提交。
- [ ] 可选：Windows runner CI，只跑 `ruff` + `pytest` + 可构建。
- **验收**：改版本号只需一处；提交信息能读出改动范围。

### 流程落地（本次新增，长期有效）

- 新功能开工前：先在本文件对应模块章节写「职责/接口/实现要点/已知坑」，再改 `src/`。
- 行为变更：同步改「§1.3 三条路径」「§2.x 对应模块」「§6 变更记录」三处，缺一不可。
- 删除功能：在 §4 记录原因与替代，避免后来者重新加回。
- 版本递增：每次代码变动交付前把 `pyproject.toml` 的 `version` 升 patch（不兼容改 minor）；
  `version_info.txt` 由 `LinuxDo加速器.spec` 打包时自动同步，**不手改**。

---

## 6. 变更记录

| 日期 | 事项 | 证据 |
| --- | --- | --- |
| 2026-12-03 | 建立功能全景（读取 `src/` 全部 12 个模块、8963 行后回填） | 本文件 |
| 2026-12-03 | 新增工作流程硬性规则（§0：方案确认、文档先行、改后复查、关键日志、清现场） | 本文件 §0、`AGENTS.md` §0 |
| 2026-12-03 | 依据源码核对：修正 §1.4 依赖图、§2.2 `https_record` 异常语义、§2.5 线程池范围与预热候选数、§2.1 meta 等待时长；补 §3 超时拆分、§4.1 新发现的文档不一致 | 本文件 §1.4 / §2.1 / §2.2 / §2.5 / §3 / §4.1 / §6 |
| 2026-12-03 | 优化三份文档：README 重写为开发者入口（简介 / 卖点 / 环境搭建 / 使用 / 限制），AGENTS.md 修正依赖表并补充文档分工，本文件增加阅读指引并清理已修复的不一致记录 | `README.md`、`AGENTS.md`、本文件 |
| 2026-12-03 | 按 62 条代码/文档审计结果补写：资源上限、系统 DNS 兜底、业务失败记账、冷却快速失败、h2 发送窗口、本地 h2 流控、304 豁免、`start` 接管副作用、日志前缀表等；§4.1 增补 5 条待修不一致 | 本文件 §1.3 / §2.1–§2.12 / §4.1 / §5 |
| 2026-12-06 | 修复「锁屏/长空闲后瘫痪」：DoH 失败不再误判无 ECH、否定缓存 60s、同端点重试、ECH 缺失快速失败、空闲重置 | 本文件 §2.1/§2.2/§2.4/§2.5；`doh.py` / `config.py` / `transport.py` / `proxy.py` |
| 2026-12-07 | `_prefetch` 等 IP 解析从 8.0s → 2.0s（日志同步改为“2s 内未回，后台继续”），消除 DoH 抖动时 8.9s 的请求延迟 | 本文件 §2.5；`proxy.py` |
| 2026-12-09 | 修复 idcflare.com 一次 10s 冷却（69 个资源失败）：学习失败/解析失败/进冷却时不再清空 `_ip_cache`；DoH 重试前 0.2s 退避；三条命中类日志改 60s 限频 | 本文件 §2.2/§2.4；`doh.py` / `config.py` / `transport.py` |
| 2026-12-09 | 日志可诊断性：轮转 2MB×3 → 5MB×5；启动记录版本/构建方式；新增配置快照；停止/关窗路径补里程碑 | 本文件 §2.1/§2.5/§2.11/§2.12；`config.py` / `cli.py` / `toggle.py` / `proxy.py` |
| 2026-12-09 | 版本号收敛为 `pyproject.toml` 单一来源：`config.app_version()`（源码读 pyproject、exe 读版本资源）+ spec 打包时同步 `version_info.txt` | 本文件 §2.1 / §5；`config.py` / `cli.py` / `LinuxDo加速器.spec` |
| 2026-12-09 | `hosts` 标记块异常形态修复：`has_block` 改为「任一标记」、`strip_block` 支持乱序/不完整清理、`revert` 写后复核 | 本文件 §2.7 / §4；`hosts.py` |
| 2026-12-09 | 失败提示按原因分类（权限 / 占用 / 手工残留）；`revert` 「无可清理内容」不写文件直接报失败；`resolve` 提示可 Ctrl+C；`_tail_and_wait` 探测间隔注释修正 | 本文件 §2.11 / §2.12；`hosts.py` / `toggle.py` / `cli.py` |
| 2026-12-09 | 4 条缺口修复：`is_running` 改 ping/pong 身份校验、`serve_control` 失败回滚 hosts、`_send_body` 超时 reset、`resolve` 默认全部；`hosts` 原子写重试 3 次、读取失败不覆写 | 本文件 §2.5/§2.7/§2.8/§2.11/§2.12；`hosts.py` / `instance.py` / `proxy.py` / `toggle.py` / `cli.py` |
