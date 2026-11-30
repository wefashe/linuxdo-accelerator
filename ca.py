'''本地根 CA 与按域名签发叶子证书。

浏览器信任本地 CA 后，本地代理才能终结 TLS 并读到明文 HTTP 请求，
再经 ECH 隧道重新加密发往 Cloudflare——这是原项目的核心链路。
'''

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CA_CERT = 'linux-test-ca.crt'
CA_KEY = 'linux-test-ca.key'
SERVER_CERT = 'linux-test-server.crt'
SERVER_KEY = 'linux-test-server.key'

CA_COMMON_NAME = 'linux-test Local CA'
VALID_DAYS = 3650


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def ensure_ca(cert_dir: Path) -> tuple[Path, Path]:
    '''确保根 CA 存在，返回 (证书路径, 私钥路径)。'''
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = cert_dir / CA_CERT, cert_dir / CA_KEY
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'linux-test'),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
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
    ca_cert_path, ca_key_path = ensure_ca(cert_dir)
    cert_path, key_path = cert_dir / SERVER_CERT, cert_dir / SERVER_KEY
    stamp = cert_dir / '.server-domains'
    wanted = sorted({d.lower() for d in domains})
    if cert_path.exists() and key_path.exists() and stamp.exists():
        if stamp.read_text('utf-8').strip() == '\n'.join(wanted):
            return cert_path, key_path

    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    assert isinstance(ca_key, ec.EllipticCurvePrivateKey)

    key = ec.generate_private_key(ec.SECP256R1())
    san: list[x509.GeneralName] = [x509.DNSName(d) for d in wanted]
    # 为所有子域也放行（后缀匹配规则下会用到）
    san += [x509.DNSName(f'*.{d}') for d in wanted]
    if listen_ip:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(listen_ip)))
        except ValueError:
            pass
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, wanted[0] if wanted else 'linux.do')]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(key_path, key)
    stamp.write_text('\n'.join(wanted), 'utf-8')
    return cert_path, key_path


def ca_fingerprint(cert_dir: Path) -> str:
    '''返回根 CA 的 SHA-256 指纹（供用户核对）。'''
    cert_path, _ = ensure_ca(cert_dir)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex().upper()
