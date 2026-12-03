#!/usr/bin/env python3
"""Exercise real mutual DTLS handshakes with disposable certificates and CRLs."""
import base64
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

probe = str(Path(sys.argv[1]).resolve())
if not shutil.which("openssl"):
    raise SystemExit("Required test tool missing: openssl")


def command(*args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"Command failed: {args}\n{result.stderr}")
    return result.stdout


with tempfile.TemporaryDirectory(prefix="kryptalink-crl-") as directory:
    root = Path(directory)
    (root / "issued").mkdir()
    (root / "index").touch()
    (root / "serial").write_text("1000\n")
    (root / "crlnumber").write_text("1000\n")
    config = root / "ca.conf"
    config.write_text(f"""[ca]
default_ca=authority
[authority]
database={root}/index
new_certs_dir={root}/issued
certificate={root}/ca.pem
private_key={root}/ca.key
serial={root}/serial
crlnumber={root}/crlnumber
default_md=sha256
default_days=1
default_crl_days=1
policy=names
[names]
commonName=supplied
""")
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=KryptaLink-CRL-CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(root / "ca.key"),
            "-out", str(root / "ca.pem"))
    pins = {}
    for name in ("a", "b"):
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", f"/CN={name}",
                "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.csr"))
        command("openssl", "ca", "-batch", "-notext", "-config", str(config),
                "-in", str(root / f"{name}.csr"), "-out", str(root / f"{name}.pem"))
        pins[name] = command("openssl", "x509", "-in", str(root / f"{name}.pem"), "-noout",
                             "-fingerprint", "-sha256").strip().split("=")[1].replace(":", "")
    arguments = [probe, str(root / "ca.pem"), str(root / "a.pem"), str(root / "a.key"), pins["b"],
                 str(root / "b.pem"), str(root / "b.key"), pins["a"]]

    def check(name, crl, success):
        result = subprocess.run(arguments + ([] if crl is None else [str(crl)]),
                                text=True, capture_output=True, timeout=25)
        authenticated = "Mutual DTLS authentication and directional key checks passed." in result.stdout
        if (result.returncode == 0) != success or authenticated != success:
            raise RuntimeError(f"{name}: unexpected result {result.returncode}\n{result.stdout}{result.stderr}")
        print(f"PASS: {name}", flush=True)

    def crl(path, *extra):
        command("openssl", "ca", "-gencrl", "-config", str(config), "-out", str(path), *extra)

    valid = root / "valid.crl"
    crl(valid)
    check("legacy credentials without CRL", None, True)
    check("valid unrevoked peers with CRL", valid, True)
    check("missing CRL fails closed", root / "missing.crl", False)
    (root / "garbage.crl").write_text("invalid CRL\n")
    check("malformed CRL fails closed", root / "garbage.crl", False)
    check("CA certificate is not accepted as a CRL", root / "ca.pem", False)
    (root / "mixed.crl").write_bytes(valid.read_bytes() + (root / "ca.pem").read_bytes())
    check("CRL file cannot extend the CA trust store", root / "mixed.crl", False)
    command("openssl", "pkcs8", "-topk8", "-in", str(root / "a.key"), "-out",
            str(root / "encrypted-key.pem"), "-passout", "pass:public-test-fixture")
    check("encrypted key supplied as CRL fails without prompting", root / "encrypted-key.pem", False)
    expired = root / "expired.crl"
    crl(expired, "-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20200102000000Z")
    check("expired CRL fails closed", expired, False)
    future = root / "future.crl"
    crl(future, "-crl_lastupdate", "20990101000000Z", "-crl_nextupdate", "20990102000000Z")
    check("not-yet-valid CRL fails closed", future, False)
    encoded = valid.read_text().splitlines()
    damaged = bytearray(base64.b64decode("".join(encoded[1:-1])))
    damaged[-1] ^= 1
    text = base64.b64encode(damaged).decode()
    (root / "bad-signature.crl").write_text("-----BEGIN X509 CRL-----\n" +
        "\n".join(text[index:index+64] for index in range(0, len(text), 64)) + "\n-----END X509 CRL-----\n")
    check("invalid CRL signature fails closed", root / "bad-signature.crl", False)
    original_index = (root / "index").read_bytes()
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=Unrelated-CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(root / "other.key"),
            "-out", str(root / "other.pem"))
    unrelated_config = root / "other.conf"
    unrelated_config.write_text(config.read_text().replace(str(root / "ca.pem"), str(root / "other.pem"))
                               .replace(str(root / "ca.key"), str(root / "other.key")))
    command("openssl", "ca", "-gencrl", "-config", str(unrelated_config), "-out", str(root / "unrelated.crl"))
    check("CRL for unrelated issuer fails closed", root / "unrelated.crl", False)
    for name in ("a", "b"):
        (root / "index").write_bytes(original_index)
        command("openssl", "ca", "-config", str(config), "-revoke", str(root / f"{name}.pem"))
        revoked = root / f"revoked-{name}.crl"
        crl(revoked)
        check(f"revoked {name} rejected despite matching pin", revoked, False)
