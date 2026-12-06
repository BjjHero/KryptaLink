#!/usr/bin/env python3
"""Unprivileged disposable credentials for the approved three-VM hub lab.

Run request on each VM. Relay only b/c CSRs to a, then run issue on a.
Distribute only ca.pem, ca.crl, pins.json and the matching node certificate.
No private key needs to leave its originating VM.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys

sys.dont_write_bytecode = True
from test_secure_tun_systemd import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("request", "issue", "check"))
    parser.add_argument("node", choices=("a", "b", "c"))
    args = parser.parse_args()
    credentials = Path(__file__).resolve().parent.parent / "credentials"
    if args.action == "check":
        from test_secure_hub_vm import configuration
        run("openssl", "verify", "-CAfile", str(credentials / "ca.pem"),
            "-CRLfile", str(credentials / "ca.crl"), "-crl_check_all", str(credentials / "peer.pem"))
        public_certificate = run("openssl", "x509", "-in", str(credentials / "peer.pem"), "-noout", "-pubkey")
        public_key = run("openssl", "pkey", "-in", str(credentials / "peer.key"), "-pubout")
        assert public_key == public_certificate, "certificate does not match the locally generated private key"
        pins = json.loads((credentials / "pins.json").read_text())
        fingerprint = run("openssl", "x509", "-in", str(credentials / "peer.pem"), "-noout", "-fingerprint", "-sha256").strip().split("=")[1].replace(":", "")
        assert fingerprint == pins[args.node], "certificate does not match node fingerprint manifest"
        config = credentials / "check-hub.conf"
        config.write_text(configuration(args.node, pins))
        run(str(credentials.parent / "build/kryptalink"), "check-hub-config", str(config))
        print(f"PASS {args.node}: CRL, certificate/key match, fingerprint and hub configuration")
        return
    if args.action == "request":
        credentials.mkdir(mode=0o700)  # Refuse to overwrite a prior identity.
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc",
            "-subj", f"/CN=kryptalink-hub-vm-{args.node}",
            "-keyout", str(credentials / "peer.key"), "-out", str(credentials / "peer.csr"))
        (credentials / "peer.key").chmod(0o600)
        print(f"Created {args.node} private key locally; relay only peer.csr")
        return
    if args.node != "a":
        parser.error("only node a issues the disposable lab certificates")
    if (credentials / "ca.pem").exists():
        parser.error("issuer already exists; preserve evidence rather than overwriting it")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
        "-subj", "/CN=KryptaLink-three-VM-disposable-CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", str(credentials / "issuer.key"), "-out", str(credentials / "ca.pem"))
    (credentials / "issuer.key").chmod(0o600)
    extension = credentials / "leaf.ext"
    extension.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                         "extendedKeyUsage=serverAuth,clientAuth\n")
    pins = {}
    for node in ("a", "b", "c"):
        csr = credentials / ("peer.csr" if node == "a" else node + ".csr")
        certificate = credentials / (node + ".pem")
        run("openssl", "x509", "-req", "-days", "1", "-in", str(csr),
            "-CA", str(credentials / "ca.pem"), "-CAkey", str(credentials / "issuer.key"),
            "-CAcreateserial", "-extfile", str(extension), "-out", str(certificate))
        pins[node] = run("openssl", "x509", "-in", str(certificate), "-noout", "-fingerprint", "-sha256").strip().split("=")[1].replace(":", "")
    (credentials / "crl-index").touch()
    (credentials / "crlnumber").write_text("1000\n")
    (credentials / "crl.conf").write_text(f"[ca]\ndefault_ca=issuer\n[issuer]\n"
        f"database={credentials}/crl-index\nnew_certs_dir={credentials}\ncertificate={credentials}/ca.pem\n"
        f"private_key={credentials}/issuer.key\ncrlnumber={credentials}/crlnumber\n"
        "default_md=sha256\ndefault_crl_days=1\n")
    run("openssl", "ca", "-gencrl", "-config", str(credentials / "crl.conf"),
        "-out", str(credentials / "ca.crl"))
    for node in pins:
        run("openssl", "verify", "-CAfile", str(credentials / "ca.pem"),
            "-CRLfile", str(credentials / "ca.crl"), "-crl_check_all", str(credentials / (node + ".pem")))
    (credentials / "pins.json").write_text(json.dumps(pins, indent=2) + "\n")
    shutil.copy2(credentials / "a.pem", credentials / "peer.pem")
    (credentials / "issuer.key").unlink()  # Issuance is complete; no retained CA signing secret.
    print("Issued and CRL-verified three distinct identities; removed disposable CA signing key")


if __name__ == "__main__":
    main()
