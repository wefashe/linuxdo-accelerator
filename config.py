'''配置与 ECH 缓存。

设计要点（对齐 Linux.do-Accelerator 的思路）：
- 配置里可填多个 DoH 端点，按顺序回退；
- ECH 配置带 TTL 缓存到本地，避免每次请求都打 DoH（私有 DoH 容易限流）；
- 私有 DoH 全部失败时，可从一个「共享同一套 CF ECH 密钥」的域名取配置；
  Cloudflare 各边缘共用同一组 ECH 密钥，实测 linux.do 与 jsdelivr.com
  的 ECHConfigList 逐字节一致。
'''

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import doh
import ech

log = logging.getLogger(__name__)


def data_dir() -> Path:
    '''项目内数据目录（<项目根>/data），随项目走，便于整体迁移/删除。'''
    d = Path(__file__).resolve().parent / 'data'
    d.mkdir(parents=True, exist_ok=True)
    return d


CONFIG_PATH = data_dir() / 'config.json'
CACHE_PATH = data_dir() / 'ech-cache.json'


@dataclass
class Config:
    '''运行时配置。字段名对齐原项目语义。'''

    # 多个私有 DoH 端点，按顺序尝试
    doh_endpoints: list[str] = field(default_factory=lambda: ['https://aaa.ddd.oaifree.com/query-dns'])
    # 全部私有 DoH 失败时，从这个域名取共享 ECH 配置（同为 Cloudflare 边缘密钥）
    ech_fallback_domain: str = 'jsdelivr.com'
    # 需要本地接管并走 ECH 的域名（后缀匹配）
    proxy_domains: list[str] = field(default_factory=lambda: ['linux.do', 'idcflare.com'])
    # 本地监听地址（刻意不用 127.0.0.1，避免与其他软件抢端口）
    listen_host: str = '127.211.73.84'
    listen_port: int = 443
    # hosts 里把这些域名指到 listen_host
    hosts_ip: str | None = None  # None 表示用 listen_host
    # ECH 缓存有效期（秒）
    ech_cache_ttl: int = 3600
    # 上游 TLS 握手超时（秒）
    connect_timeout: float = 10.0
    # 是否校验上游证书（原项目此处关闭了校验，我们保持开启）
    verify_upstream: bool = True

    @property
    def hosts_target(self) -> str:
        return self.hosts_ip or self.listen_host

    def matches(self, host: str) -> bool:
        '''后缀匹配：host 等于某条规则或以 ".<规则>" 结尾。'''
        host = host.lower().rstrip('.')
        return any(host == d or host.endswith('.' + d) for d in (x.lower() for x in self.proxy_domains))


def load_config(path: Path | None = None) -> Config:
    p = path or CONFIG_PATH
    if not p.exists():
        cfg = Config()
        save_config(cfg, p)
        return cfg
    try:
        raw = json.loads(p.read_text('utf-8'))
    except (json.JSONDecodeError, OSError, ValueError):
        # 配置损坏时回退默认，避免所有命令因一个坏文件集体崩溃
        cfg = Config()
        save_config(cfg, p)
        return cfg
    if not isinstance(raw, dict):
        cfg = Config()
        save_config(cfg, p)
        return cfg
    known = {f for f in Config.__dataclass_fields__}
    return Config(**{k: v for k, v in raw.items() if k in known})


def save_config(cfg: Config, path: Path | None = None) -> None:
    p = path or CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(asdict(cfg), indent=2, ensure_ascii=False), 'utf-8')


class EchProvider:
    '''获取某域名的 ECHConfigList：缓存 -> 多 DoH -> 共享密钥域名回退。'''

    def __init__(self, cfg: Config, cache_path: Path | None = None) -> None:
        self.cfg = cfg
        self.cache_path = cache_path or CACHE_PATH
        self._cache: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if self.cache_path.exists():
            try:
                self._cache = json.loads(self.cache_path.read_text('utf-8'))
            except (json.JSONDecodeError, OSError):
                self._cache = {}

    def _save(self) -> None:
        try:
            self.cache_path.write_text(json.dumps(self._cache, indent=2), 'utf-8')
        except OSError:
            pass

    def _cached(self, host: str) -> bytes | None:
        item = self._cache.get(host)
        if not item:
            return None
        if time.time() > item.get('expires', 0):
            log.debug('ECH 缓存 %s 已过期', host)
            return None
        import base64

        try:
            raw = base64.b64decode(item['ech'])
            log.debug('ECH 缓存命中 %s', host)
            return raw
        except (KeyError, ValueError):
            return None

    def _store(self, host: str, raw: bytes) -> None:
        import base64

        self._cache[host] = {
            'ech': base64.b64encode(raw).decode(),
            'expires': time.time() + self.cfg.ech_cache_ttl,
            'fetched_at': int(time.time()),
        }
        self._save()

    def get(self, host: str, use_cache: bool = True) -> tuple[bytes | None, str]:
        '''返回 (ECHConfigList 原始字节, 来源说明)。拿不到返回 (None, 原因)。'''
        if use_cache:
            hit = self._cached(host)
            if hit:
                return hit, f'{host}(缓存)'

        # 1) 直接查目标域名的 HTTPS RR
        try:
            log.debug('DoH 查询 %s 的 HTTPS RR', host)
            rec = doh.https_record(host, self.cfg.doh_endpoints)
            if rec and rec.ech:
                self._store(host, rec.ech)
                log.debug('取得 %s 的 ECH 配置（%dB）', host, len(rec.ech))
                return rec.ech, host
        except (RuntimeError, OSError, ValueError) as e:
            detail = str(e).splitlines()[-1] if str(e) else type(e).__name__
            log.debug('DoH 查询 %s 失败: %s', host, e)
        else:
            detail = '目标域名无 ech 记录'

        # 2) 回退到共享 CF 密钥的域名
        fb = self.cfg.ech_fallback_domain
        if fb and fb != host:
            log.debug('尝试共享密钥回退: %s', fb)
            try:
                rec = doh.https_record(fb, self.cfg.doh_endpoints)
                if rec and rec.ech:
                    self._store(host, rec.ech)
                    return rec.ech, f'{fb}(共享密钥回退)'
            except (RuntimeError, OSError, ValueError) as e:
                detail += f'; 回退也失败: {type(e).__name__}'
                log.debug('回退域名 %s 也失败: %s', fb, e)

        stale = self._cache.get(host)
        if stale:
            import base64

            try:
                return base64.b64decode(stale['ech']), f'{host}(过期缓存兜底)'
            except (KeyError, ValueError):
                pass
        return None, detail

    def describe(self, host: str) -> str:
        raw, src = self.get(host)
        if not raw:
            return f'{host}: 未取得 ECH 配置（{src}）'
        ec = ech.parse_best(raw)
        return f'{host} <- {src}: {ec.describe() if ec else f"{len(raw)}B 解析失败"}'
