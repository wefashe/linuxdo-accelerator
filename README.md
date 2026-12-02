# LinuxDo 加速器

`linux.do` 本地加速器（Python 实现）。

原理：用私有 DoH 拿到真实 IP 与 ECH 配置 → 在本机终结 TLS → 再以 **ECH 加密的
ClientHello** 发往 Cloudflare。浏览器以为自己直连 `linux.do`，运营商看到的却是
一个无害的域名，于是不再 RST。

## 功能

| 能力 | 说明 |
| --- | --- |
| 绕过 SNI 阻断 | 对启用 ECH 的站点（如 `linux.do`），把真实域名放进加密的内层 ClientHello，外层只暴露 `cloudflare-ech.com` |
| 绕过 DNS 污染 | 用私有 DoH（RFC 8484）自己查真实 IP，不走被污染的系统 DNS |
| 通过 Cloudflare 人机验证 | 本地与上游都使用 HTTP/2，握手指纹伪装成 Chrome；验证在**真实浏览器**里完成，本程序只负责把请求加密转发 |
| `raw.githubusercontent.com` 加速 | 它既无 ECH、SNI 又被封，转发前自动重写到 jsDelivr 镜像 |

## 能加速哪些站点

| 域名 | 能否加速 | 原因 |
| --- | --- | --- |
| `linux.do` | ✅ | 在 Cloudflare 上且启用 ECH |
| `github.com` / `*.githubusercontent.com` / `githubassets.com` | ✅ | 只被 DNS 污染，SNI 未封 |
| `raw.githubusercontent.com` | ✅ | 无 ECH 且 SNI 被封，改走 jsDelivr 镜像 |
| `google.com` / `youtube.com` | ❌ | 既不在 Cloudflare、也无 ECH，无可用镜像 |
| 普通国内站点 | 不需要 | 本来就能访问 |

**这不是通用梯子**：只处理上表这几类域名，其他流量完全不碰。

## 安装

```powershell
uv sync
```

## 用法

打包后只有一个 `LinuxDo加速器.exe`：

| 操作 | 效果 |
| --- | --- |
| **双击** | 先无窗口运行，UAC 后在**一个**控制台窗口里开启加速（自动装证书 + 改 hosts + 起代理），就绪后自动用系统默认浏览器打开 `linux.do` |
| **关闭控制台窗口** | 停止并自动还原 hosts（程序显式捕获关窗事件，不会把网络弄坏） |
| **Ctrl+C** | 停止并自动还原 |
| **再次双击** | 有实例在跑 → 通知它停止并还原；没在跑 → 开启 |
| `--uninstall` | 一键还原：停代理、撤 hosts、卸载根证书 |
| `--status` | 弹窗显示当前状态 |

控制台会实时打印每个请求的结果：

```text
14:23:08  接管域名：linux.do, connect.linux.do, ...（配置里的全部域名，含常用子域）..., githubassets.com
14:23:08  正在监听：127.211.73.84:443
14:23:08  已就绪，现在可以访问 https://linux.do
14:23:11  [200] GET  /                        0.43s   503.0 KB
14:23:12  [404] GET  /favicon.ico             0.21s     1.2 KB
14:23:15  [ERR] GET  /api/foo                 RuntimeError: 上游超时
```

行末数字是这条响应的总大小；上游用 chunked 传输（如长轮询）时先显示 `0 B`，
传输结束后补一行 `↳ 实际传输 …` 给出真实字节数。

## 使用前提（很重要）

这个工具只能处理三类域名：

1. 在 Cloudflare 上且启用了 **ECH** → 走加密隧道
2. 只被 **DNS 污染**、SNI 未封 → 走真实 IP 直连
3. 上述都不满足但有可用镜像 → 走 URL 重写

另外：

- 根证书装的是**本机私有 CA**，不对任何第三方站点生效；
- 浏览器如果开了「安全 DNS（DoH）」，会**绕过 hosts** 导致失效，需要关掉；
- Firefox 用自己的证书库，需要单独导入
  `%LOCALAPPDATA%\linuxdo-accelerator\certs\linuxdo-accelerator-ca.crt`；
- `443` 端口若被其他加速器（如 Steam++ / Watt Toolkit）占用会启动失败，
  关掉对方的「系统加速」即可。

## 数据与日志位置

| 内容 | 位置 |
| --- | --- |
| 根 CA、服务器证书、配置、ECH 缓存 | `%LOCALAPPDATA%\linuxdo-accelerator\` |
| 日志（排错用，2MB 自动轮转、保留 3 份） | `%TEMP%\linuxdo-accelerator\logs\` |

证书必须持久保存：每次启动重新生成的话，系统信任库里的旧 CA 就对不上，
浏览器会报证书错误。日志则只用于排错。

**exe 旁边不会生成任何文件**，放在任何目录都行。想彻底清干净：删掉上面两个目录，
或直接跑 `--uninstall`（它会把根证书也从系统信任库移除）。

## 交付给别人的方式

把 `LinuxDo加速器.exe` 单独发给对方即可。首次双击会在
`%LOCALAPPDATA%\linuxdo-accelerator\` 生成证书与配置，日志写在
`%TEMP%\linuxdo-accelerator\logs\`。

## 依赖

`utls`（BoringSSL 绑定，必须——CPython 3.12 的 `ssl` 不支持 ECH）、
`h2`（HTTP/2 客户端与服务端）、`cryptography`（签发证书）。
