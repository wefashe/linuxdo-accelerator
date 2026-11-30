'''ECHConfigList 解析（RFC 9849 §4）。

HTTPS RR 的 ech 参数值就是一个 ECHConfigList 的线格式：
    ECHConfigList = uint16 length ; ECHConfigListInner
    ECHConfig     = uint16 version(0xfe0d) ; uint16 length ; ECHConfigContents
    ECHConfigContents = HpkeKeyConfig ; uint8 maximum_name_length ;
                        opaque public_name<1..255> ; Extension extensions<0..2^16-1>

我们只需要 config_id / kem_id / public_key / cipher_suites / public_name，
public_name 就是 outer ClientHello 用的 SNI（Cloudflare 全网为 cloudflare-ech.com）。
'''

from __future__ import annotations

import struct
from dataclasses import dataclass

ECH_VERSION = 0xFE0D

KEM_NAMES = {0x0010: 'X25519', 0x0011: 'P-256', 0x0012: 'P-384', 0x0020: 'X25519MLKEM768'}

# HPKE AEAD 0x0001-0x0003 与 KDF 0x0001-0x0003 组合的 4 字节 cipher_suite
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
    '''一条可用的 ECHConfig（只保留我们关心的字段）。'''

    version: int
    config_id: int
    kem_id: int
    public_key: bytes
    cipher_suites: list[str]
    maximum_name_length: int
    public_name: str

    @property
    def kem(self) -> str:
        return KEM_NAMES.get(self.kem_id, f'0x{self.kem_id:04x}')

    def describe(self) -> str:
        return (
            f'version=0x{self.version:04x} config_id={self.config_id} kem={self.kem} '
            f'public_key={len(self.public_key)}B cipher_suites={self.cipher_suites} '
            f'public_name={self.public_name}'
        )


def _parse_contents(version: int, body: bytes) -> EchConfig:
    if len(body) < 4:
        raise ValueError('ECHConfigContents 过短')
    config_id = body[0]
    kem_id = struct.unpack('>H', body[1:3])[0]
    pk_len = struct.unpack('>H', body[3:5])[0]
    public_key = body[5 : 5 + pk_len]
    off = 5 + pk_len
    cs_len = struct.unpack('>H', body[off : off + 2])[0]
    cs_raw = body[off + 2 : off + 2 + cs_len]
    off += 2 + cs_len
    max_name_len = body[off]
    off += 1
    name_len = body[off]
    public_name = body[off + 1 : off + 1 + name_len].decode('ascii', 'replace')
    return EchConfig(
        version=version,
        config_id=config_id,
        kem_id=kem_id,
        public_key=public_key,
        cipher_suites=[CIPHER_SUITES.get(cs_raw[k : k + 4], cs_raw[k : k + 4].hex()) for k in range(0, len(cs_raw), 4)],
        maximum_name_length=max_name_len,
        public_name=public_name,
    )


def parse_list(raw: bytes) -> list[EchConfig]:
    '''解析 ech 参数值（ECHConfigList 线格式），返回其中所有 version=0xfe0d 的配置。'''
    if len(raw) < 2:
        raise ValueError('ECHConfigList 过短')
    total = struct.unpack('>H', raw[:2])[0]
    body = raw[2 : 2 + total]
    out, i = [], 0
    while i + 4 <= len(body):
        version, ln = struct.unpack('>HH', body[i : i + 4])
        chunk = body[i + 4 : i + 4 + ln]
        i += 4 + ln
        if version == ECH_VERSION and len(chunk) == ln:
            try:
                out.append(_parse_contents(version, chunk))
            except (IndexError, struct.error):
                continue
    return out


def parse_best(raw: bytes) -> EchConfig | None:
    '''取第一条可解析的配置。'''
    configs = parse_list(raw)
    return configs[0] if configs else None
