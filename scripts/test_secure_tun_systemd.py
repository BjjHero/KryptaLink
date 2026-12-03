#!/usr/bin/env python3
"""Root-only, disposable systemd + two-network-namespace deployment lab."""
import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile
import time


def run(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True, timeout=45)
    if check and result.returncode:
        raise RuntimeError(f"{args}: {result.stdout}{result.stderr}")
    return result.stdout


def until(predicate, description, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out: {description}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("report_directory", type=Path)
    parser.add_argument("--hub", action="store_true", help="exercise the hub service with a one-peer config on each side")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires explicit approval and root; uses runtime systemd units")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    for tool in ("systemctl", "journalctl", "ip", "ping", "openssl", "useradd", "userdel"):
        if not shutil.which(tool):
            parser.error(f"Required test tool missing: {tool}")
    source = Path(__file__).resolve().parent.parent
    report = args.report_directory.resolve()
    report.mkdir(parents=True, exist_ok=False)
    base = Path(tempfile.mkdtemp(prefix="kryptalink-systemd-lab-", dir="/opt"))
    token = "kl7" + base.name.rsplit("-", 1)[-1][:6]
    account = token
    instances = (token + "a", token + "b")
    template_name = f"kryptalink-lab-{token}@"
    units = [template_name + name + ".service" for name in instances]
    unit_files = []
    namespaces = []
    created_account = False
    invocations = []
    evidence = []

    def net(index, *command):
        return run("ip", "netns", "exec", instances[index], *command)

    def journal(invocation):
        return run("journalctl", "--no-pager", "-o", "cat",
                   f"_SYSTEMD_INVOCATION_ID={invocation}")

    def events(invocation):
        return [json.loads(line) for line in journal(invocation).splitlines()
                if line.startswith('{"event":')]

    def assert_clean():
        for index, name in enumerate(instances):
            links = json.loads(net(index, "ip", "-json", "link", "show"))
            assert not any(link["ifname"] == name for link in links), links
            assert not net(index, "ss", "-H", "-uan", "sport", "=", ":51820",
                           "or", "sport", "=", ":51821").strip()

    def start_pair(action):
        run("systemctl", action, units[1])
        until(lambda: ":51821" in net(1, "ss", "-H", "-uan"), "responder listening")
        run("systemctl", action, units[0])
        current = [run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()
                   for unit in units]
        invocations.extend(current)
        until(lambda: all(any(e["event"] == ("peer_authenticated" if args.hub else "tunnel_authenticated") for e in events(i))
                          for i in current), "both peers authenticated")
        return current

    try:
        os.chmod(base, 0o755)
        run("useradd", "--system", "--user-group", "--no-create-home", "--shell",
            "/usr/sbin/nologin", account)
        created_account = True
        owner = pwd.getpwnam(account)
        shutil.copy2(args.binary.resolve(), base / "kryptalink")
        shutil.copy2(source / "scripts/kryptalink-tun", base / "kryptalink-tun")
        for name in ("kryptalink", "kryptalink-tun"):
            os.chmod(base / name, 0o755)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=KryptaLink-systemd-lab", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(base / "ca.key"),
            "-out", str(base / "ca.pem"))
        os.chmod(base / "ca.key", 0o600)
        pins = []
        for index, name in enumerate(instances):
            config = base / name
            config.mkdir(mode=0o750)
            os.chown(config, 0, owner.pw_gid)
            run("openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj",
                f"/CN={name}", "-keyout", str(config / "peer.key"), "-out", str(config / "peer.csr"))
            run("openssl", "x509", "-req", "-days", "1", "-in", str(config / "peer.csr"),
                "-CA", str(base / "ca.pem"), "-CAkey", str(base / "ca.key"), "-CAcreateserial",
                "-out", str(config / "peer.pem"))
            shutil.copy2(base / "ca.pem", config / "ca.pem")
            for filename in ("peer.key", "peer.pem", "ca.pem"):
                os.chown(config / filename, owner.pw_uid, owner.pw_gid)
                os.chmod(config / filename, 0o600)
            pins.append(run("openssl", "x509", "-in", str(config / "peer.pem"), "-noout",
                            "-fingerprint", "-sha256").strip().split("=")[1].replace(":", ""))
            run("ip", "netns", "add", name)
            namespaces.append(name)
            net(index, "ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "lab-a", "netns", instances[0], "type", "veth",
            "peer", "name", "lab-b", "netns", instances[1])
        for index, name in enumerate(instances):
            config = base / name
            net(index, "ip", "address", "add", f"192.0.2.{index + 1}/30", "dev", f"lab-{'ab'[index]}")
            net(index, "ip", "link", "set", f"lab-{'ab'[index]}", "up")
            (config / "peer.conf").write_text(
                f"role={'initiator' if index == 0 else 'responder'}\ntun_name={name}\n"
                f"local_ip=192.0.2.{index + 1}\npeer_ip=192.0.2.{2 - index}\n"
                "control_port=51821\ndata_port=51820\nsession_id=7\n"
                f"ca=ca.pem\ncertificate=peer.pem\nprivate_key=peer.key\npeer_pin={pins[1-index]}\n")
            os.chown(config / "peer.conf", 0, owner.pw_gid)
            os.chmod(config / "peer.conf", 0o640)
            (config / "network.env").write_text(f"TUN_ADDRESS=10.77.0.{index + 1}/30\n")
            if args.hub:
                (config / "hub.conf").write_text(f"tun_name={name}\nlocal_ip=192.0.2.{index+1}\n"
                    f"tunnel_ip=10.77.0.{index+1}\nca=ca.pem\ncertificate=peer.pem\nprivate_key=peer.key\n"
                    f"idle_timeout_seconds=300\npeer={'initiator' if index == 0 else 'responder'},"
                    f"192.0.2.{2-index},51821,51820,7,10.77.0.{2-index},{pins[1-index]}\n")
                os.chown(config / "hub.conf", 0, owner.pw_gid)
                os.chmod(config / "hub.conf", 0o640)
            unit = (source / ("packaging/kryptalink-hub@.service" if args.hub else "packaging/kryptalink@.service")).read_text()
            unit = unit.replace("/usr/local/bin/kryptalink", str(base / "kryptalink"))
            unit = unit.replace("/usr/local/libexec/kryptalink-tun", str(base / "kryptalink-tun"))
            unit = unit.replace("/etc/kryptalink", str(base))
            unit = unit.replace("User=kryptalink", f"User={account}")
            unit = unit.replace("Group=kryptalink", f"Group={account}")
            unit = unit.replace("${TUN_ADDRESS} kryptalink", "${TUN_ADDRESS} " + account)
            unit = unit.replace("[Service]", f"[Service]\nNetworkNamespacePath=/run/netns/{name}")
            path = Path("/run/systemd/system") / units[index]
            path.write_text(unit)
            unit_files.append(path)
        run("systemctl", "daemon-reload")
        runs = []
        for cycle, action in (("start", "start"), ("restart", "restart")):
            current = start_pair(action)
            runs.append((cycle, current))
            for index, unit in enumerate(units):
                pid = run("systemctl", "show", "-p", "MainPID", "--value", unit).strip()
                status = Path(f"/proc/{pid}/status").read_text()
                fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
                assert all(int(value) == owner.pw_uid for value in fields["Uid"].split()), status
                assert all(int(fields[key].strip(), 16) == 0 for key in
                           ("CapEff", "CapPrm", "CapBnd", "CapAmb")), status
                assert fields["NoNewPrivs"].strip() == "1", status
                (report / f"{cycle}-{index}-status.txt").write_text(status)
                for size in (56, 1356):
                    output = net(index, "ping", "-n", "-c", "3" if size == 56 else "1",
                                 "-W", "2", "-M", "do", "-s", str(size), f"10.77.0.{2-index}")
                    assert "0% packet loss" in output, output
                    evidence.append(output)
            print(f"PASS: {cycle}, dedicated UID, zero capabilities, traffic", flush=True)
        run("systemctl", "stop", *units)
        assert_clean()
        for cycle, current in runs:
            for index, invocation in enumerate(current):
                log = journal(invocation)
                (report / f"{cycle}-{index}.log").write_text(log)
                stopped = [e for e in events(invocation) if e["event"] == ("hub_stopped" if args.hub else "tunnel_stopped")]
                assert len(stopped) == 1 and stopped[0]["delivered" if args.hub else "tun_written"] == 8, stopped
            print(f"PASS: {cycle} shutdown counters and cleanup", flush=True)
        # A credential failure must also run privileged teardown.
        if args.hub:
            config = base / instances[0] / "hub.conf"
            config.write_text(config.read_text().replace("local_ip=192.0.2.1", "local_ip=192.0.2.99"))
        else:
            (base / instances[0] / "peer.key").unlink()
        run("systemctl", "start", units[0], check=False)
        until(lambda: run("systemctl", "is-failed", units[0], check=False).strip() == "failed",
              "post-setup startup failure")
        until(lambda: run("systemctl", "show", "-p", "SubState", "--value", units[0]).strip()
              == "failed", "failure cleanup")
        assert_clean()
        print("PASS: failed-start cleanup", flush=True)
        (report / "result.txt").write_text("PASS: service start, stop, restart, least privilege, traffic, failed-start cleanup\n")
    finally:
        for unit in units:
            run("systemctl", "stop", unit, check=False)
            (report / (unit + ".log")).write_text(run("journalctl", "--no-pager", "-o", "cat", "-u", unit, check=False))
            run("systemctl", "reset-failed", unit, check=False)
        for path in unit_files:
            path.unlink(missing_ok=True)
        run("systemctl", "daemon-reload", check=False)
        for name in namespaces:
            run("ip", "netns", "del", name, check=False)
        if created_account:
            run("userdel", account)
        # Only remove the exact directory created by mkdtemp above.
        assert base.parent == Path("/opt") and base.name.startswith("kryptalink-systemd-lab-")
        shutil.rmtree(base)
        (report / "traffic.txt").write_text("\n".join(evidence))
        print(f"Evidence: {report}", flush=True)


if __name__ == "__main__":
    main()
