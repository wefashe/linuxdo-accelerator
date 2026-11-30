# linux-test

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

## 用法

```powershell
# 1. 生成并信任本地根 CA（会打印指纹，便于核对）
uv run python main.py ca
#    或尝试直接导入系统信任库
uv run python main.py ca --install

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

## 结构

| 文件 | 职责 |
| --- | --- |
| `doh.py` | RFC 8484 二进制查询 + RFC 9460 HTTPS RR 解析 |
| `ech.py` | ECHConfigList 解析（config_id / kem / public_name） |
| `config.py` | 配置、多 DoH 回退、ECH 缓存 |
| `transport.py` | utls(BoringSSL) 带 ECH 建连 + 最小 HTTP/1.1 客户端 |
| `ca.py` | 本地根 CA 与域名证书签发 |
| `hosts.py` | hosts 写入与还原 |
| `proxy.py` | 本地 TLS 终结代理 |
| `cli.py` | 命令行入口 |
| `main.py` | 程序入口（`python main.py <子命令>`） |

## 与原项目的两点差异

1. **不关闭上游证书校验。** 原项目用 `NoCertificateVerification` 无条件关闭校验，
   在它自己要对抗的网络环境里等于把会话交给中间人。这里默认开启校验（ECH 生效时
   CF 返回真实域名证书，能正常通过）。
2. **不做 root 常驻 helper。** 原项目的特权 helper 存在任意本地用户驱动 root 操作的问题，
   这里改为「需要时手动以管理员身份执行 `hosts on/off`」。

## 依赖

`utls`（BoringSSL 绑定，必须——CPython 3.12 的 `ssl` 不支持 ECH）、`dnspython`、`cryptography`。

> 注意：`utls.SSLContext.set_ech_configs()` 是**非变异方法**，会返回一个新的 context。
> 写成 `ctx.set_ech_configs(x)` 而不用返回值，ECH 不会生效（只会发 GREASE 占位）。
