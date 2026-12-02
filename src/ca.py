'''本地证书颁发机构（CA） —— 让浏览器相信「我就是 linux.do」。

════════════════════════════════════════════════════════════════════
【先搞清楚：为什么需要证书？】
════════════════════════════════════════════════════════════════════

HTTPS 的核心是 TLS 握手。握手时服务器必须拿出一张证书，证明
「我确实是 linux.do」。浏览器会检查：
  1. 证书上的域名和我要访问的一致吗？
  2. 这张证书是不是一个「我信任的机构」签发的？

本程序不可能拿到 linux.do 的真实证书（那只有 CF 有），所以换个思路：
自己当一个 CA，自己签一张 linux.do 的证书，再让用户把我们的 CA
装进系统的「受信任根证书」列表。

  用户把我们的 CA 加入信任
        ↓
  我们签的 linux.do 证书就被认为是合法的
        ↓
  浏览器愿意和本程序完成 TLS 握手
        ↓
  本程序能读到明文请求（这才是目的）

════════════════════════════════════════════════════════════════════
【三级证书结构】
════════════════════════════════════════════════════════════════════

  根 CA（自签，10 年有效，装进系统信任库）
    └─ 服务器证书（域名 = linux.do，由上面的根 CA 签发）
         └─ 发给浏览器，浏览器追到根 CA 就认可

════════════════════════════════════════════════════════════════════
【安全提醒（很重要）】
════════════════════════════════════════════════════════════════════

根 CA 的私钥可以签发任意网站的证书。如果它泄露到别人手里，
对方就能冒充任何 HTTPS 网站。所以：
  - 私钥只存在本机用户目录（%LOCALAPPDATA%），不要拷贝/分享
  - 不想用了请用 --uninstall 把它从系统信任库删干净
'''

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

# 仅供类型检查器/IDE 使用。TYPE_CHECKING 在运行时是 False，所以这一块
# 不会真的导入，不影响下面“延迟到函数内部导入”的优化。
if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ec

# cryptography 不在这里导入：它的二进制部分（cryptography._rust.pyd）有
# 9.44MB，首次加载实测要 ~0.2 秒；而双击启动的主流程和 --status 都不签发证书。
# 改成在用到的函数内部导入——import 系统会缓存，重复调用几乎零开销。
# 签名里的类型注解不受影响：本文件开了 from __future__ import annotations，
# 注解只以字符串保存，定义时不会求值。

log = logging.getLogger(__name__)

# 证书与密钥文件名（改名后旧文件不会被复用，会重新生成一套）
CA_CERT = 'linuxdo-accelerator-ca.crt'
CA_KEY = 'linuxdo-accelerator-ca.key'
SERVER_CERT = 'linuxdo-accelerator-server.crt'
SERVER_KEY = 'linuxdo-accelerator-server.key'

CA_COMMON_NAME = 'LinuxDo Accelerator Local CA'
CA_ORG = 'LinuxDo Accelerator'
VALID_DAYS = 3650
# 服务器证书的域名指纹文件（内容不变就复用，变了才重签）
SERVER_STAMP = '.server-domains'


def _now() -> dt.datetime:
    '''统一取 UTC 时间（证书里的时间字段按 UTC 解释）。'''
    return dt.datetime.now(dt.UTC)


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    '''把私钥以 PEM 写入磁盘。'''
    from cryptography.hazmat.primitives import serialization
    # 不加密（NoEncryption）：程序要在无人值守启动时自己读私钥，
    # 给它再加密码就得把密码也存下来，等于把保护换成另一种明文。
    # 真正的保护是：私钥只放本机用户目录、目录权限 + 不要外传（见模块导读）。
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def ensure_ca(cert_dir: Path) -> tuple[Path, Path]:
    '''确保根 CA 存在，返回 (证书路径, 私钥路径)。'''
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = cert_dir / CA_CERT, cert_dir / CA_KEY
    if cert_path.exists() and key_path.exists():
        try:
            x509.load_pem_x509_certificate(cert_path.read_bytes())
            serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
            return cert_path, key_path
        except (OSError, ValueError, TypeError) as e:
            # 文件在但内容坏了：继续用会让后续签名和系统信任库对不上，
            # 只能重新生成一套（用户需要重新安装 CA）。
            # 技术细节（异常类型与原因）只进文件：用户既看不懂也做不了什么
            log.debug('[cert] 原有根证书不可用（%s），将重新生成一套', e)
            # 旧 CA 换了之后，它签发的服务器证书也失效，删掉域名指纹强制重签
            try:
                (cert_dir / SERVER_STAMP).unlink()
            except OSError as e:
                # ★ 删不掉指纹 → 下一步会误以为“服务器证书仍然有效”而不重签，
                #   结果新 CA 配旧证书，浏览器报「证书无效」。不记日志根本查不出。
                log.debug(
                    '[cert] 删除域名指纹 %s 失败（%s），服务器证书可能不会重签',
                    SERVER_STAMP, e,
                )

    # 首次运行（或文件被删）才会走到这里，值得提示一句：
    # 新生成了 CA，意味着要重新往系统信任库装一次。
    log.debug('[cert] 已生成新的根证书（%s）', CA_CERT)

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, CA_ORG),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        # 起始时间往前推一天：防止用户机器时钟比签发时刻慢几分钟，
        # 否则浏览器会判「证书尚未生效」。
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=VALID_DAYS))
        # path_length=0：本 CA 只能签叶子证书，不能再签出下级 CA，
        # 把它的权限限到最小。
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                # key_cert_sign：CA 必须能签证书；其余用途全部关掉，
                # 避免这张证书还能被拿去当服务器证书用。
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(key_path, key)
    return cert_path, key_path


def ensure_server_cert(cert_dir: Path, domains: list[str], listen_ip: str | None = None) -> tuple[Path, Path]:
    '''按域名集合签发叶子证书（缺省不为每个请求单独签，域名变了才重签）。'''
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    ca_cert_path, ca_key_path = ensure_ca(cert_dir)
    cert_path, key_path = cert_dir / SERVER_CERT, cert_dir / SERVER_KEY
    stamp = cert_dir / SERVER_STAMP
    wanted = sorted({d.lower() for d in domains})
    # CN 用配置里的第一个域名（主域名），而不是排序后的结果，
    # 否则用户看证书会看到 idcflare.com 而困惑
    primary = (domains[0] if domains else 'linux.do').lower()
    stamp_text = '\n'.join([primary, *wanted])
    if cert_path.exists() and key_path.exists() and stamp.exists():
        if stamp.read_text('utf-8').strip() == stamp_text:
            return cert_path, key_path

    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
        # 不用 assert：-O 下会被移除，且 AssertionError 对用户毫无意义
        raise ValueError(f'根 CA 私钥类型异常: {type(ca_key).__name__}')

    key = ec.generate_private_key(ec.SECP256R1())
    san: list[x509.GeneralName] = [x509.DNSName(d) for d in wanted]
    # 为所有子域也放行（后缀匹配规则下会用到）
    san += [x509.DNSName(f'*.{d}') for d in wanted]
    if listen_ip:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(listen_ip)))
        except ValueError:
            # 不是合法 IP（比如配了域名）：跳过 IP SAN。
            # ★ 后果是「用 IP 直接访问时证书不匹配」，必须留个记录。
            log.debug('[cert] 监听地址 %s 不是合法 IP，证书里不添加 IP SAN', listen_ip)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, primary)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        # ca=False：叶子证书，不能再签其他证书。
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        # SERVER_AUTH：只用于“服务器身份”，再次防止被拿去当 CA 用。
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(key_path, key)
    stamp.write_text(stamp_text, 'utf-8')
    return cert_path, key_path


def ca_fingerprint(cert_dir: Path) -> str:
    '''返回根 CA 的 SHA-256 指纹（供用户核对）。'''
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert_path, _ = ensure_ca(cert_dir)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def _run_certutil(args: list[str]) -> tuple[int, str]:
    '''调用 certutil 并返回 (退出码, 输出)。'''
    try:
        # CREATE_NO_WINDOW：certutil 是控制台程序，若父进程没有控制台
        # （例如 AllocConsole 失败的回退场景）它就会弹一个黑窗
        no_window = 0x08000000 if os.name == 'nt' else 0
        p = subprocess.run(
            ['certutil', *args],
            capture_output=True,
            text=True,
            timeout=30,
            encoding='utf-8',
            errors='replace',
            creationflags=no_window,
        )
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def _ca_thumbprint(cert_dir: Path) -> tuple[Path, str]:
    '''返回 (CA 证书路径, SHA-1 指纹)。certutil 按指纹查找最可靠。'''
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert_path, _ = ensure_ca(cert_dir)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    # 这里的 SHA-1 **不是用来签名**，而是当“证书库里的索引键”：
    # Windows 证书库的 thumbprint 就是 SHA-1，certutil -store Root <thumb>
    # 只认这个值。安全审计看到它不必惊慌：证书本身的签名在 ensure_ca 里
    # 用的是 SHA-256，本行只影响“怎么把证书从库里找出来”。
    return cert_path, cert.fingerprint(hashes.SHA1()).hex()


def is_ca_trusted(cert_dir: Path) -> bool:
    '''根 CA 是否已在 Windows「受信任的根证书颁发机构」里。

    不要看 certutil 退出码：实测传入不存在的指纹时它仍返回 0，
    甚至退回列出别的证书。只有输出里真出现该 SHA-1 才算命中。
    '''
    _path, thumb = _ca_thumbprint(cert_dir)
    _rc, out = _run_certutil(['-store', 'Root', thumb])
    return thumb.lower() in out.lower()


def install_ca(cert_dir: Path) -> bool:
    '''把根 CA 装进系统信任库（需管理员）。已装则直接返回 True。

    两条成功日志都用 DEBUG：证书处于正常状态是预期结果，不需要每次启动
    都在控制台报告一遍。真正需要用户感知的失败用 log.error。
    想确认证书状态请看 --status（会显示“根证书可信”）。
    '''
    cert_path, _ = ensure_ca(cert_dir)
    if is_ca_trusted(cert_dir):
        log.debug('[cert] 根证书已就绪（已在系统「受信任的根证书」中）')
        return True
    rc, out = _run_certutil(['-addstore', '-f', 'Root', str(cert_path)])
    if rc != 0:
        # rc 与 certutil 原文只进文件；对用户只说“没能完成设置”
        # （具体提示由调用方给，见 toggle.start / cli.cmd_ca）
        log.debug('[cert] 安装根 CA 失败（rc=%s）：%s', rc, out.strip()[:500])
        return False
    log.debug('[cert] 根证书已写入系统信任库')
    return True


def uninstall_ca(cert_dir: Path) -> bool:
    '''从系统信任库删除根 CA（需管理员）。没装也算成功。'''
    # 只需要指纹（certutil 按指纹删除），路径用不上，用 _ 前缀表明是故意忽略
    _cert_path, thumb = _ca_thumbprint(cert_dir)
    if not is_ca_trusted(cert_dir):
        log.debug('[cert] 根 CA 不在信任库中，无需删除')
        return True
    rc, out = _run_certutil(['-delstore', 'Root', thumb])
    if rc != 0:
        log.debug('[cert] 删除根 CA 失败（rc=%s）：%s', rc, out.strip()[:500])
        return False
    log.debug('[cert] 根 CA 已从系统信任库删除')
    return True
