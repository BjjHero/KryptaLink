#!/usr/bin/env python3
"""Console-launched, bounded M7 VM acceptance runner. Never accepts shell commands."""
import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
from test_secure_tun_systemd import run, until


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("initiator", "responder"))
    parser.add_argument("local_ip")
    parser.add_argument("peer_ip")
    parser.add_argument("--attempt", type=int, default=2)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run with sudo in the VM console after reviewing this script")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    source = Path(__file__).resolve().parent.parent
    if args.attempt < 1:
        parser.error("attempt must be positive")
    control = source / "vm-control" / f"attempt-{args.attempt}"
    if not control.is_dir():
        parser.error("prepare the dedicated vm-control directory first")
    report = Path(f"/run/kryptalink-m7-vm-report-010efba-{args.attempt}")
    report.mkdir(mode=0o755)  # Refuse an existing report; preserve past evidence.
    base = Path(tempfile.mkdtemp(prefix="kryptalink-m7-vm-", dir="/opt"))
    account = "kl7vm" + base.name.rsplit("-", 1)[-1][:6]
    unit = "kryptalink-m7-vm.service"
    unit_path = Path("/run/systemd/system") / unit
    if run("systemctl", "show", "-p", "LoadState", "--value", unit).strip() != "not-found":
        parser.error("dedicated test service already exists; inspect it before proceeding")
    if any(link["ifname"] == "kl7vm0" for link in json.loads(run("ip", "-json", "link", "show"))):
        parser.error("dedicated test interface already exists")
    if run("ss", "-H", "-uan", "sport", "=", ":51820", "or", "sport", "=", ":51821").strip():
        parser.error("test UDP ports are already in use")
    created = False
    try:
        os.chmod(base, 0o755)
        run("useradd", "--system", "--user-group", "--no-create-home", "--shell",
            "/usr/sbin/nologin", account)
        created = True
        owner = pwd.getpwnam(account)
        for filename, original in (("kryptalink", source / "build/kryptalink"),
                                   ("kryptalink-tun", source / "scripts/kryptalink-tun")):
            shutil.copy2(original, base / filename)
            os.chmod(base / filename, 0o755)
        config = base / "config"
        config.mkdir(mode=0o750)
        os.chown(config, 0, owner.pw_gid)
        for filename in ("ca.pem", "peer.pem", "peer.key"):
            shutil.copy2(source / "credentials" / filename, config / filename)
            os.chown(config / filename, owner.pw_uid, owner.pw_gid)
            os.chmod(config / filename, 0o600)
        pin = (source / "credentials/peer-pin").read_text().strip()
        address = "10.77.0.1/30" if args.role == "initiator" else "10.77.0.2/30"
        (config / "peer.conf").write_text(f"role={args.role}\ntun_name=kl7vm0\n"
            f"local_ip={args.local_ip}\npeer_ip={args.peer_ip}\ncontrol_port=51821\n"
            "data_port=51820\nsession_id=7\nca=ca.pem\ncertificate=peer.pem\n"
            f"private_key=peer.key\npeer_pin={pin}\n")
        os.chown(config / "peer.conf", 0, owner.pw_gid)
        os.chmod(config / "peer.conf", 0o640)
        (config / "network.env").write_text(f"TUN_ADDRESS={address}\n")
        text = (source / "packaging/kryptalink@.service").read_text()
        text = text.replace("%i", "kl7vm0").replace("/etc/kryptalink/kl7vm0", str(config))
        text = text.replace("/usr/local/bin/kryptalink", str(base / "kryptalink"))
        text = text.replace("/usr/local/libexec/kryptalink-tun", str(base / "kryptalink-tun"))
        text = text.replace("User=kryptalink", "User=" + account).replace("Group=kryptalink", "Group=" + account)
        text = text.replace("${TUN_ADDRESS} kryptalink", "${TUN_ADDRESS} " + account)
        unit_path.write_text(text)
        run("systemctl", "daemon-reload")
        (report / "ready").touch()
        print("READY: waiting for the coordinator's start flag; Ctrl+C cancels safely", flush=True)
        until(lambda: (control / "start.flag").exists(), "coordinator start", seconds=1800)
        run("systemctl", "start", unit)
        invocation = run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()

        def journal():
            return run("journalctl", "--no-pager", "-o", "cat", f"_SYSTEMD_INVOCATION_ID={invocation}")

        until(lambda: '"event":"tunnel_authenticated"' in journal(), "peer authentication", seconds=20)
        pid = run("systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        status = Path(f"/proc/{pid}/status").read_text()
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        assert all(int(value) == owner.pw_uid for value in fields["Uid"].split()), status
        assert all(int(fields[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb")), status
        assert fields["NoNewPrivs"].strip() == "1"
        (report / "status.txt").write_text(status)
        (report / "authenticated").touch()
        until(lambda: (control / "traffic.flag").exists(), "traffic flag", seconds=300)
        destination = "10.77.0.2" if args.role == "initiator" else "10.77.0.1"
        traffic = run("ping", "-n", "-c", "10", "-W", "2", destination)
        traffic += run("ping", "-n", "-c", "1", "-W", "2", "-M", "do", "-s", "1356", destination)
        (report / "traffic.txt").write_text(traffic)
        assert traffic.count("0% packet loss") == 2, traffic
        (report / "traffic-done").touch()
        until(lambda: (control / "stop.flag").exists(), "stop flag", seconds=300)
        run("systemctl", "stop", unit)
        assert not any(link["ifname"] == "kl7vm0" for link in json.loads(run("ip", "-json", "link", "show")))
        assert not run("ss", "-H", "-uan", "sport", "=", ":51820", "or", "sport", "=", ":51821").strip()
        stopped = [json.loads(line) for line in journal().splitlines() if line.startswith('{"event":"tunnel_stopped"')]
        assert len(stopped) == 1 and stopped[0]["tun_written"] == 22, stopped
        assert stopped[0]["dropped_peer"] == 0 and stopped[0]["dropped_tun"] == 0, stopped
        (report / "result.txt").write_text("PASS: authentication, dedicated UID, zero capabilities, bidirectional traffic, cleanup\n")
    finally:
        run("systemctl", "stop", unit, check=False)
        (report / "service.log").write_text(run("journalctl", "--no-pager", "-o", "cat", "-u", unit, check=False))
        run("systemctl", "reset-failed", unit, check=False)
        unit_path.unlink(missing_ok=True)
        run("systemctl", "daemon-reload", check=False)
        if created:
            run("userdel", account)
        assert base.parent == Path("/opt") and base.name.startswith("kryptalink-m7-vm-")
        shutil.rmtree(base)
        (report / "finished").touch()
        print(f"Stopped and cleaned up. Evidence: {report}", flush=True)


if __name__ == "__main__":
    main()
