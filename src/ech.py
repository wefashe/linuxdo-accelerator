'''ECH 配置解析 —— 读懂 Cloudflare 发下来的"加密封包说明"。

════════════════════════════════════════════════════════════════════
【先解决最大的疑问：ECH 到底是什么？】
════════════════════════════════════════════════════════════════════

正常情况下，你访问 https://linux.do 时，浏览器在 TLS 握手的第一个包
（ClientHello）里会**明文**写出「我要访问 linux.do」。

运营商只要在那一个包里看一眼，发现是 linux.do，就直接掐断连接（发 RST）。
这就是所谓的 SNI 阻断 —— 连接在真正加密之前就已经被识别了。

ECH（Encrypted Client Hello，加密的 ClientHello）的做法是：
  把一个"真名"藏进加密的信封里，信封外面只写一个假名。

    外层（明文，运营商能看到）：  SNI = cloudflare-ech.com
    内层（加密，只有 CF 能解）：  SNI = linux.do

运营商看到的是 cloudflare-ech.com —— 一个完全无害的域名，于是放行。
Cloudflare 收到后用私钥拆开信封，知道你要访问 linux.do，正常回源。

【那这个"信封"是怎么封的？需要一把公钥】

封口需要 Cloudflare 的公钥。这把公钥（连同算法参数）就是本模块解析的东西，
它叫 ECHConfigList，由 DNS 的 HTTPS 记录下发（见 doh.py）。

【本模块做的事】

把那段二进制"公钥配置"读懂，提取四个关键信息：
  1. public_name  → 外层要伪装成哪个域名（本项目实测是 cloudflare-ech.com）
  2. public_key   → 用来加密的 CF 公钥
  3. config_id    → 这套配置的编号（CF 轮换密钥时会变）
  4. kem_id       → 用哪种密钥交换算法

其中 public_name 是我们真正要用的——没有它，utls 就不知道该在外层写什么。

【为什么这些字节能直接喂给 utls？】

因为 ECHConfigList 本身就是标准线格式（wire format）。
utls/BoringSSL 需要的就是这个原始字节串，不要求我们先解析成对象。
本模块的解析只是为了**显示和调试**（比如 `ech` 命令打印配置内容），
真正的加密交给 utls 自己去读原始字节。
'''

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass

log = logging.getLogger(__name__)

# ECH 的版本号。0xFE0D 是当前草案定稿的版本（RFC 9849）。
# 看到别的版本号说明格式可能不同，我们只认这个。
ECH_VERSION = 0xFE0D

# ── 密钥交换算法（KEM = Key Encapsulation Mechanism）编号 ──────────
# 这些数字来自 IANA 的 HPKE 注册表。名字仅用于显示。
KEM_NAMES = {
    0x0010: 'X25519',          # 经典椭圆曲线算法
    0x0011: 'P-256',           # NIST 曲线
    0x0012: 'P-384',           # NIST 曲线
    0x0020: 'X25519MLKEM768',  # ★ 后量子混合算法，CF 目前用的就是它
}

# ── 加密套件（4 字节 = 2 字节 KDF + 2 字节 AEAD）──────────────────
# 前两字节是密钥派生函数（KDF），后两字节是对称加密算法（AEAD）。
CIPHER_SUITES = {
    b'\x00\x01\x00\x01': 'HKDF-SHA256/AES-128-GCM',
    b'\x00\x01\x00\x02': 'HKDF-SHA256/AES-256-GCM',
    b'\x00\x01\x00\x03': 'HKDF-SHA256/ChaCha20Poly1305',
    b'\x00\x02\x00\x01': 'HKDF-SHA384/AES-128-GCM',
    b'\x00\x02\x00\x02': 'HKDF-SHA384/AES-256-GCM',
    b'\x00\x02\x00\x03': 'HKDF-SHA384/ChaCha20Poly1305',
    b'\x00\x03\x00\x01': 'HKDF-SHA512/AES-128-GCM',
    b'\x00\x03\x00\x02': 'HKDF-SHA512/AES-256-GCM',
    b'\x00\x03\x00\x03': 'HKDF-SHA512/ChaCha20Poly1305',
}


@dataclass
class EchConfig:
    '''一条 ECH 配置里我们关心的字段。

    字段顺序和二进制格式一一对应，方便对照着看。
    '''

    version: int              # 协议版本，正常是 0xFE0D
    config_id: int            # 配置编号（0~255），CF 轮换密钥时会变
    kem_id: int               # 密钥交换算法编号
    public_key: bytes         # ★ CF 的公钥，用来加密那个"信封"
    cipher_suites: list[str]  # 支持的加密套件（显示用）
    maximum_name_length: int  # 内层域名最长允许多少字节
    public_name: str          # ★ 外层伪装的域名（SNI）

    @property
    def kem(self) -> str:
        '''把算法编号翻译成可读名字，查不到就显示十六进制。'''
        return KEM_NAMES.get(self.kem_id, f'0x{self.kem_id:04x}')

    def describe(self) -> str:
        '''拼一行可读的摘要，供 `ech` 命令打印。'''
        return (
            f'version=0x{self.version:04x} config_id={self.config_id} kem={self.kem} '
            f'public_key={len(self.public_key)}B cipher_suites={self.cipher_suites} '
            f'public_name={self.public_name}'
        )


def _parse_contents(version: int, body: bytes) -> EchConfig:
    '''解析一条 ECHConfig 的内容部分。

    ┌─ 二进制布局（RFC 9849 §4）──────────────────────────────────┐
    │ config_id            1 字节                                  │
    │ kem_id               2 字节                                  │
    │ public_key 长度      2 字节                                  │
    │ public_key           N 字节（N = 上面的长度）                │
    │ cipher_suites 长度   2 字节                                  │
    │ cipher_suites        M 字节（每 4 字节一个套件）             │
    │ maximum_name_length  1 字节                                  │
    │ public_name 长度     1 字节                                  │
    │ public_name          K 字节                                  │
    │ extensions           剩余部分（本项目不解析）                │
    └──────────────────────────────────────────────────────────────┘

    注意：这是"长度前缀"格式，每读一段都要先读长度、再按长度取内容，
    所以每一步都必须检查"剩下的够不够"，否则就会读到越界的数据。
    下面每一处 if 都是这个目的——不是多余的防御，是必须的。
    '''
    # 最少需要 5 字节：config_id(1) + kem_id(2) + public_key 长度(2)
    if len(body) < 5:
        raise ValueError('ECHConfigContents 过短')

    # ① 配置编号
    config_id = body[0]

    # ② 密钥交换算法（大端 2 字节）
    kem_id = struct.unpack('>H', body[1:3])[0]

    # ③ 公钥：先读长度，再按长度取
    pk_len = struct.unpack('>H', body[3:5])[0]
    public_key = body[5 : 5 + pk_len]
    if len(public_key) != pk_len:
        # 声称的长度比实际数据还长 → 数据被截断，放弃
        raise ValueError('ECHConfigContents 的 public_key 长度越界')

    # ④ 加密套件列表：同样先读长度
    off = 5 + pk_len
    if off + 2 > len(body):
        raise ValueError('ECHConfigContents 缺少 cipher_suites 长度')
    cs_len = struct.unpack('>H', body[off : off + 2])[0]
    cs_raw = body[off + 2 : off + 2 + cs_len]
    off += 2 + cs_len

    # ⑤ 后面还需要两个字节：maximum_name_length(1) + public_name 长度(1)
    if off + 2 > len(body):
        raise ValueError('ECHConfigContents 缺少 public_name 段')
    max_name_len = body[off]
    off += 1

    # ⑥ ★ 最关键的一项：外层伪装的域名
    # 这里刻意**不**校验 name_len 是否超出剩余字节：切片会自然截断，
    # 得到的是不完整的域名，上层拿它去握手会立刻失败（错得很明显）；
    # 比在这里抛异常、把整条配置丢掉（程序会“以为该域不用 ECH”）更容易定位。
    name_len = body[off]
    public_name = body[off + 1 : off + 1 + name_len].decode('ascii', 'replace')

    return EchConfig(
        version=version,
        config_id=config_id,
        kem_id=kem_id,
        public_key=public_key,
        # 把 4 字节一组的套件翻译成名字；不认识的显示十六进制
        cipher_suites=[
            CIPHER_SUITES.get(cs_raw[k : k + 4], cs_raw[k : k + 4].hex())
            for k in range(0, len(cs_raw), 4)
        ],
        maximum_name_length=max_name_len,
        public_name=public_name,
    )


def parse_list(raw: bytes) -> list[EchConfig]:
    '''解析一整段 ECHConfigList（可能包含多条配置）。

    外层结构：
      ┌────────────────┬──────────────────────────────────────┐
      │ 总长度(2 字节) │ 一条或多条 ECHConfig                 │
      └────────────────┴──────────────────────────────────────┘

    每条 ECHConfig 又是：
      ┌────────────┬──────────┬─────────────────────────────┐
      │ 版本(2)    │ 长度(2)  │ 内容（见 _parse_contents）  │
      └────────────┴──────────┴─────────────────────────────┘

    Cloudflare 通常只下发一条。但协议允许有多条（比如新旧密钥并存），
    所以这里做成循环，把能认的都收集起来。

    ★ 容错策略：某一条解析失败时**跳过它继续下一条**，而不是整体报错。
      因为线上真的会遇到字段错位/截断的畸形数据，一条坏数据不应该让
      整个程序失去 ECH 能力（那等于直接断网）。
    '''
    if len(raw) < 2:
        raise ValueError('ECHConfigList 过短')

    # 前 2 字节是后面内容的总长度
    total = struct.unpack('>H', raw[:2])[0]
    body = raw[2 : 2 + total]

    out, i = [], 0
    # 每条至少需要 4 字节头（版本 2 + 长度 2）
    while i + 4 <= len(body):
        version, ln = struct.unpack('>HH', body[i : i + 4])
        chunk = body[i + 4 : i + 4 + ln]
        i += 4 + ln

        # 只处理我们认识的版本，且长度必须和声称的一致
        if version == ECH_VERSION and len(chunk) == ln:
            try:
                out.append(_parse_contents(version, chunk))
            except (IndexError, struct.error, ValueError) as e:
                # 单条损坏 → 跳过，不影响其它。
                # 但要留一条痕迹：完全静默的话，线上出现反常数据时
                # 日志里看不出“跳过过一条”，排查会变成猜。
                log.debug('[ech] 跳过损坏的 ECHConfig（version=0x%04x %dB）：%s: %s',
                          version, ln, type(e).__name__, e)
                continue
    return out


def parse_best(raw: bytes) -> EchConfig | None:
    '''取第一条能解析的配置；一条都没有时返回 None。

    名字叫 best 其实只是"第一条"。因为 CF 下发的顺序就是优先级顺序，
    第一条即最优，不需要我们额外排序。
    '''
    configs = parse_list(raw)
    return configs[0] if configs else None
