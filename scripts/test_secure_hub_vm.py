#!/usr/bin/env python3
"""Approved console-launched three-VM hub lab; flags select fixed actions only."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from test_secure_tun_systemd import run, until

NODES = {"a": ("192.168.56.101", "10.77.0.1"),
         "b": ("192.168.56.102", "10.77.0.2"),
         "c": ("192.168.56.103", "10.77.0.3")}


def configuration(node, pins):
    local, tunnel = NODES[node]
    text = (f"tun_name=kl9vm0\nlocal_ip={local}\ntunnel_ip={tunnel}\n"
            "ca=ca.pem\ncertificate=peer.pem\nprivate_key=peer.key\ncrl=ca.crl\n"
            "idle_timeout_seconds=60\nmax_session_age_seconds=60\nrekey_interval_seconds=10\n")
    if node == "a":
        for client, control, data, session in (("b", 51821, 51820, 11), ("c", 51823, 51822, 12)):
            address, tunnel = NODES[client]
            text += f"peer=responder,{address},{control},{data},{session},{tunnel},{pins[client]}\n"
    else:
        control, data, session = (51821, 51820, 11) if node == "b" else (51823, 51822, 12)
        text += f"peer=initiator,{NODES['a'][0]},{control},{data},{session},{NODES['a'][1]},{pins['a']}\n"
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", choices=tuple(NODES))
    parser.add_argument("--attempt", type=int, default=1)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("launch with sudo in the approved VM console; never share passwords")
    if args.attempt < 1 or args.attempt > 99:
        parser.error("attempt must be 1-99")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    for tool in ("systemctl", "journalctl", "ip", "ss", "ping", "useradd", "userdel"):
        if not shutil.which(tool):
            parser.error(f"Required test dependency missing: {tool}")
    source = Path(__file__).resolve().parent.parent
    control = source / "vm-control" / f"attempt-{args.attempt}"
    if not control.is_dir():
        parser.error("prepare vm-control/attempt-N first")
    addresses = json.loads(run("ip", "-json", "address", "show"))
    if not any(a.get("local") == NODES[args.node][0] for link in addresses for a in link.get("addr_info", [])):
        parser.error("node's expected underlay IP is not assigned locally")
    unit = "kryptalink-m9-hub-vm.service"
    unit_path = Path("/run/systemd/system") / unit
    if unit_path.exists() or run("systemctl", "show", "-p", "LoadState", "--value", unit).strip() != "not-found":
        parser.error("test unit already exists; inspect before retrying")
    if any(link["ifname"] == "kl9vm0" for link in json.loads(run("ip", "-json", "link", "show"))):
        parser.error("test TUN already exists")
    for port in range(51820, 51824):
        if run("ss", "-H", "-uan", "sport", "=", f":{port}").strip():
            parser.error(f"test UDP port {port} is occupied")
    network = ipaddress.ip_network("10.77.0.0/24")
    for route in json.loads(run("ip", "-json", "route", "show", "table", "all")):
        destination = route.get("dst", "default")
        if destination != "default" and ipaddress.ip_network(destination, strict=False).overlaps(network):
            parser.error("existing route overlaps the disposable tunnel network")
    pins = json.loads((source / "credentials/pins.json").read_text())
    if set(pins) != set(NODES) or any(not re.fullmatch(r"[0-9a-fA-F]{64}", pin) for pin in pins.values()):
        parser.error("invalid peer fingerprint manifest")
    report = Path(f"/run/kryptalink-hub-vm-report-0999902-{args.attempt}")
    report.mkdir(mode=0o755)  # Never overwrite earlier evidence.
    base = Path(tempfile.mkdtemp(prefix="kryptalink-m9-hub-vm-", dir="/opt"))
    account = "kl9" + base.name.rsplit("-", 1)[-1][:8]
    created = False
    invocations = []

    def interrupted(signum, frame):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)

    def save(name, text):
        path = report / name
        path.write_text(text)
        path.chmod(0o644)

    def marker(name):
        save(name, "\n")

    def wait(name, seconds=600):
        until(lambda: (control / (name + ".flag")).exists(), name, seconds=seconds)

    def journal():
        return "".join(run("journalctl", "--no-pager", "-o", "cat", f"_SYSTEMD_INVOCATION_ID={i}") for i in invocations)

    def events():
        return [json.loads(line) for line in journal().splitlines() if line.startswith('{"event":')]

    def authenticated():
        peers = range(2) if args.node == "a" else range(1)
        return all(any(e["event"] == "peer_authenticated" and e.get("peer") == peer for e in events()) for peer in peers)

    def status():
        pid = run("systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        text = Path(f"/proc/{pid}/status").read_text()
        fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
        assert all(int(uid) == owner.pw_uid for uid in fields["Uid"].split()), text
        assert all(int(fields[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb")), text
        assert fields["NoNewPrivs"].strip() == "1", text
        save("status.txt", text)

    def start():
        run("systemctl", "start", unit)
        invocation = run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()
        assert invocation
        invocations.append(invocation)

    def stop():
        run("systemctl", "stop", unit)
        assert not any(link["ifname"] == "kl9vm0" for link in json.loads(run("ip", "-json", "link", "show")))
        for port in range(51820, 51824):
            assert not run("ss", "-H", "-uan", "sport", "=", f":{port}").strip()

    def traffic(name, targets, count=10, strict=True):
        output = ""
        for target in targets:
            result = run("ping", "-n", "-c", str(count), "-i", "0.1", "-W", "2", target, check=False)
            output += result
            save(name, output)
            if strict:
                assert f"{count} received, 0% packet loss" in result, result
            else:
                summary = re.search(r"(\d+) packets transmitted, (\d+) received", result)
                assert summary and int(summary[2]) >= int(summary[1]) * 0.9, result
            if count == 10:
                large = run("ping", "-n", "-c", "1", "-W", "2", "-M", "do", "-s", "1356", target)
                output += large
                save(name, output)
                assert "1 received, 0% packet loss" in large, large

    try:
        os.chmod(base, 0o755)
        run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", account)
        created = True
        owner = pwd.getpwnam(account)
        for name, original in (("kryptalink", source / "build/kryptalink"),
                               ("kryptalink-tun", source / "scripts/kryptalink-tun")):
            shutil.copy2(original, base / name)
            (base / name).chmod(0o755)
        config = base / "config"
        config.mkdir(mode=0o750)
        os.chown(config, 0, owner.pw_gid)
        for name in ("ca.pem", "ca.crl", "peer.pem", "peer.key"):
            shutil.copy2(source / "credentials" / name, config / name)
            os.chown(config / name, 0, owner.pw_gid)
            (config / name).chmod(0o640)
        good_config = configuration(args.node, pins)
        config_path = config / "hub.conf"
        config_path.write_text(good_config)
        os.chown(config_path, 0, owner.pw_gid)
        config_path.chmod(0o640)
        (config / "network.env").write_text(f"TUN_ADDRESS={NODES[args.node][1]}/24\n")
        text = (source / "packaging/kryptalink-hub@.service").read_text()
        text = text.replace("%i", "kl9vm0").replace("/etc/kryptalink/kl9vm0", str(config))
        text = text.replace("/usr/local/bin/kryptalink", str(base / "kryptalink"))
        text = text.replace("/usr/local/libexec/kryptalink-tun", str(base / "kryptalink-tun"))
        text = text.replace("User=kryptalink", "User=" + account).replace("Group=kryptalink", "Group=" + account)
        text = text.replace("${TUN_ADDRESS} kryptalink", "${TUN_ADDRESS} " + account)
        unit_path.write_text(text)
        run("systemctl", "daemon-reload")
        marker("ready")
        print("READY: waiting for coordinator start; Ctrl+C cleans up safely", flush=True)
        wait("start", seconds=1800)
        start()
        until(authenticated, "initial authentication", seconds=45)
        status()
        marker("authenticated")
        wait("traffic")
        targets = [NODES["b"][1], NODES["c"][1]] if args.node == "a" else [NODES["a"][1]]
        traffic("traffic.txt", targets)
        marker("traffic-done")
        wait("renewal")
        traffic("renewal-traffic.txt", [targets[-1]], count=250, strict=False)
        expected = range(2) if args.node == "a" else range(1)
        until(lambda: all(sum(e["event"] == "peer_authenticated" and e.get("peer") == peer for e in events()) >= 3
                          for peer in expected), "repeated renewal", seconds=20)
        marker("renewal-done")
        wait("isolate")
        if args.node == "b":
            stop()
        else:
            traffic("isolation-traffic.txt", [NODES["c"][1] if args.node == "a" else NODES["a"][1]],
                    count=120, strict=False)
        marker("isolation-done")
        wait("reconnect")
        if args.node == "b":
            start()
            until(lambda: any(e["event"] == "peer_authenticated" for e in
                  [json.loads(line) for line in run("journalctl", "--no-pager", "-o", "cat",
                      f"_SYSTEMD_INVOCATION_ID={invocations[-1]}").splitlines() if line.startswith('{"event":')]),
                  "reconnect authentication", seconds=45)
            status()
            traffic("reconnect-traffic.txt", [NODES["a"][1]])
        marker("reconnect-done")
        wait("bad-pin")
        if args.node == "b":
            stop()
            wrong = dict(pins, a="0" * 64)
            config_path.write_text(configuration(args.node, wrong))
            start()
            until(lambda: 'peer certificate fingerprint mismatch' in run("journalctl", "--no-pager", "-o", "cat",
                  f"_SYSTEMD_INVOCATION_ID={invocations[-1]}"), "wrong pin rejection", seconds=45)
            recent = run("journalctl", "--no-pager", "-o", "cat", f"_SYSTEMD_INVOCATION_ID={invocations[-1]}")
            assert '"event":"peer_authenticated"' not in recent, recent
            save("bad-pin.log", recent)
        else:
            traffic("bad-pin-isolation-traffic.txt", [NODES["c"][1] if args.node == "a" else NODES["a"][1]],
                    count=120, strict=False)
        marker("bad-pin-done")
        wait("restore")
        if args.node == "b":
            stop()
            config_path.write_text(good_config)
            start()
            until(lambda: '"event":"peer_authenticated"' in run("journalctl", "--no-pager", "-o", "cat",
                  f"_SYSTEMD_INVOCATION_ID={invocations[-1]}"), "restored authentication", seconds=45)
            traffic("restore-traffic.txt", [NODES["a"][1]])
        marker("restore-done")
        wait("stop")
        stop()
        save("result.txt", "PASS: concurrent encrypted peers; MTU; renewal; independent client stop/reconnect; wrong-pin rejection; cleanup\n")
    finally:
        run("systemctl", "stop", unit, check=False)
        save("service.log", journal())
        run("systemctl", "reset-failed", unit, check=False)
        unit_path.unlink(missing_ok=True)
        run("systemctl", "daemon-reload", check=False)
        # This helper checks its marker before deleting the dedicated interface.
        run("python3", str(source / "scripts/kryptalink-tun"), "down", "kl9vm0", check=False)
        if created:
            run("userdel", account)
        assert base.parent == Path("/opt") and base.name.startswith("kryptalink-m9-hub-vm-")
        shutil.rmtree(base)
        marker("finished")
        print(f"Stopped and cleaned up. Evidence: {report}", flush=True)


if __name__ == "__main__":
    main()
