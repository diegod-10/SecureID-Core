import base64
import datetime as dt
import ipaddress
import os
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

os.umask(0o077)
keys = Path("/keys")
def save_once(path, value):
    if not path.exists():
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(value)
        tmp.replace(path)

def private_key(name):
    path = keys / name
    if not path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        save_once(path, key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return serialization.load_pem_private_key(path.read_bytes(), password=None)

private_key("jwt.pem")
save_once(keys / "mfa", base64.urlsafe_b64encode(os.urandom(32)))
save_once(keys / "app-pass", secrets.token_hex(32).encode())
# PostgreSQL reads these files as its own container user.
for name, value in [("postgres", secrets.token_hex(32).encode()),
                    ("app", (keys / "app-pass").read_bytes())]:
    path = Path("/dbpass") / name
    save_once(path, value)
    path.chmod(0o444)
tls = private_key("tls.pem")
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = dt.datetime.now(dt.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(tls.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                       x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(tls, hashes.SHA256()))
(keys / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
