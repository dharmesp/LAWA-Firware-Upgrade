"""Create (or renew) the self-signed HTTPS certificate in certs/ for this PC.

Valid for localhost, 127.0.0.1, this PC's name and its current IP addresses.
Run automatically by run-https.bat; safe to run again (does nothing while the certificate is still good).
"""
import datetime
import ipaddress
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

D = Path(__file__).parent / "certs"
CRT, KEY = D / "server.crt", D / "server.key"


def names():
    dns, ips = {"localhost"}, {"127.0.0.1", "::1"}
    host = socket.gethostname()
    dns.add(host)
    try:
        dns.add(socket.getfqdn())
    except Exception:
        pass
    try:
        for ip in socket.gethostbyname_ex(host)[2]:
            ips.add(ip)
    except Exception:
        pass
    try:                                   # the address this PC uses to reach the network (UDP connect sends nothing)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(d for d in dns if d), sorted(ips)


def still_good():
    try:
        c = x509.load_pem_x509_certificate(CRT.read_bytes())
        if not KEY.exists():
            return False
        left = c.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        have = {str(i) for i in san.get_values_for_type(x509.IPAddress)} | set(san.get_values_for_type(x509.DNSName))
        dns, ips = names()
        return left.days > 30 and set(dns) | set(ips) <= have
    except Exception:
        return False


def make():
    D.mkdir(exist_ok=True)
    dns, ips = names()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAWA Firmware Upgrade"),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LAWA Firmware Upgrade (self-signed)")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    KEY.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
    CRT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return dns, ips


if __name__ == "__main__":
    if still_good():
        print("HTTPS certificate is up to date.")
    else:
        d, i = make()
        print("Created HTTPS certificate for:", ", ".join(d + i))
    sys.exit(0)
