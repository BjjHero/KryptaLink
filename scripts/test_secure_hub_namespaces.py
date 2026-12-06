#!/usr/bin/env python3
"""Multi-client real-TUN lab; invoke inside a fresh unprivileged user/net namespace."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from test_secure_tun_systemd import run, until


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("report_directory", type=Path)
    parser.add_argument("--periodic-rekey", action="store_true")
    parser.add_argument("--crl", action="store_true")
    parser.add_argument("--revoke-active", action="store_true")
    parser.add_argument("--standalone-lifetime", action="store_true")
    parser.add_argument("--lifetime-role", choices=("initiator", "responder"), default="responder")
    parser.add_argument("--rekey-test-interval", type=int, default=2)
    parser.add_argument("--suspend-shim", type=Path, help="test-only CLOCK_BOOTTIME preload helper")
    args = parser.parse_args()
    if args.suspend_shim:
        args.suspend_shim = args.suspend_shim.resolve(strict=True)
        if not (args.revoke_active or args.standalone_lifetime):
            parser.error("--suspend-shim requires --revoke-active or --standalone-lifetime")
    if args.revoke_active:
        args.crl = True
    mapping = Path("/proc/self/uid_map").read_text().split()
    if os.geteuid() != 0 or len(mapping) != 3 or mapping[2] != "1":
        parser.error("use unshare --user --map-root-user --net --mount --fork; never run in the host namespace")
    for tool in ("unshare", "nsenter", "ip", "ping", "ss", "openssl", "setpriv"):
        if not shutil.which(tool): parser.error(f"Required test tool missing: {tool}")
    report = args.report_directory.resolve()
    report.mkdir(parents=True, exist_ok=False)
    source = Path(__file__).resolve().parent.parent
    binary = args.binary.resolve()
    base = Path(tempfile.mkdtemp(prefix="kryptalink-hub-lab-"))
    clock_file = base / "clock-advance"
    clock_file.write_text("0\n")
    holders, processes, streams = [], [], []
    ping_outputs = []
    runtime = ["setpriv", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"]

    def clock_environment(index, target=0):
        if not args.suspend_shim or index != target:
            return None
        return dict(os.environ, LD_PRELOAD=str(args.suspend_shim),
                    KRYPTALINK_TEST_CLOCK_ADVANCE_FILE=str(clock_file))

    def resume_after_suspend():
        replacement = base / "clock-next"
        replacement.write_text("60\n")
        replacement.replace(clock_file)
        return time.monotonic()

    def net(index, *command):
        return run("nsenter", f"--net=/proc/{holders[index].pid}/ns/net", "--", *command)

    def events(name):
        path = report / (name + ".log")
        return [json.loads(line) for line in path.read_text().splitlines() if line.startswith('{"event":')]

    def launch(index, attack=False):
        name = ("hub", "a", "b")[index]
        log_name = name + ("-attack" if attack else "")
        stream = (report / (log_name + ".log")).open("a")
        streams.append(stream)
        process = subprocess.Popen(["nsenter", f"--net=/proc/{holders[index].pid}/ns/net", "--",
            *runtime, str(binary), "secure-hub", "--config", str(base / (log_name + ".conf"))],
            stdout=stream, stderr=stream, env=clock_environment(index))
        processes.append(process)
        return process

    def ping(index, destination):
        output = net(index, "ping", "-n", "-c", "3", "-i", "0.1", "-W", "2", destination)
        output += net(index, "ping", "-n", "-c", "1", "-W", "2", "-M", "do", "-s", "1356", destination)
        assert output.count("0% packet loss") == 2, output
        ping_outputs.append(output)

    def stop(process):
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        process.wait(timeout=15)
        assert process.returncode == 0, process.returncode
        assert time.monotonic() - started < 2, "shutdown failed to cancel pending handshakes promptly"

    try:
        parent = os.readlink("/proc/self/ns/net")
        for _ in range(3):
            holder = subprocess.Popen(["unshare", "--net", "sleep", "240"])
            holders.append(holder)
            until(lambda: os.readlink(f"/proc/{holder.pid}/ns/net") != parent, "network namespace")
            net(len(holders) - 1, "ip", "link", "set", "lo", "up")
        net(0, "ip", "link", "add", "br0", "type", "bridge")
        net(0, "ip", "address", "add", "192.0.2.1/24", "dev", "br0")
        net(0, "ip", "link", "set", "br0", "up")
        for index in (1, 2):
            run("ip", "link", "add", f"hub-{index}", "type", "veth", "peer", "name", f"peer-{index}")
            run("ip", "link", "set", f"hub-{index}", "netns", str(holders[0].pid))
            run("ip", "link", "set", f"peer-{index}", "netns", str(holders[index].pid))
            net(0, "ip", "link", "set", f"hub-{index}", "master", "br0")
            net(0, "ip", "link", "set", f"hub-{index}", "up")
            net(index, "ip", "address", "add", f"192.0.2.{index + 1}/24", "dev", f"peer-{index}")
            net(index, "ip", "link", "set", f"peer-{index}", "up")
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=KryptaLink-hub-lab", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(base / "ca.key"),
            "-out", str(base / "ca.pem"))
        pins = {}
        for index, name in enumerate(("hub", "a", "b")):
            run("openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", f"/CN={name}",
                "-keyout", str(base / (name + ".key")), "-out", str(base / (name + ".csr")))
            run("openssl", "x509", "-req", "-days", "1", "-in", str(base / (name + ".csr")),
                "-CA", str(base / "ca.pem"), "-CAkey", str(base / "ca.key"), "-CAcreateserial",
                "-out", str(base / (name + ".pem")))
            pins[name] = run("openssl", "x509", "-in", str(base / (name + ".pem")), "-noout",
                "-fingerprint", "-sha256").strip().split("=")[1].replace(":", "")
            net(index, "python3", str(source / "scripts/kryptalink-tun"), "up", name + "0",
                f"10.77.0.{index + 1}/24", "root")
        for index, name in enumerate(("hub", "a", "b")):
            text = f"tun_name={name}0\nlocal_ip=192.0.2.{index + 1}\ntunnel_ip=10.77.0.{index + 1}\n"
            text += f"ca=ca.pem\ncertificate={name}.pem\nprivate_key={name}.key\nidle_timeout_seconds=3\n"
            if index == 0:
                text += f"peer=responder,192.0.2.2,51821,51820,11,10.77.0.2,{pins['a']}\n"
                text += f"peer=responder,192.0.2.3,51823,51822,12,10.77.0.3,{pins['b']}\n"
            else:
                control, data, session = ((51821, 51820, 11) if index == 1 else (51823, 51822, 12))
                text += f"peer=initiator,192.0.2.1,{control},{data},{session},10.77.0.1,{pins['hub']}\n"
            (base / (name + ".conf")).write_text(text)
            if args.periodic_rekey:
                config_path = base / (name + ".conf")
                config_path.write_text(text.replace("idle_timeout_seconds=3", "idle_timeout_seconds=60")
                    + f"rekey_interval_seconds={args.rekey_test_interval}\n")
            if args.crl:
                with (base / (name + ".conf")).open("a") as settings:
                    settings.write("crl=ca.crl\n")
            if args.revoke_active:
                settings_path = base / (name + ".conf")
                settings_path.write_text(settings_path.read_text().replace("idle_timeout_seconds=3", "idle_timeout_seconds=60")
                    + f"max_session_age_seconds={6 if index == 0 else 60}\nrekey_interval_seconds=3\n")
            run(str(binary), "check-hub-config", str(base / (name + ".conf")))
        if args.crl:
            (base / "crl-index").touch()
            (base / "crlnumber").write_text("1000\n")
            (base / "crl.conf").write_text(f"[ca]\ndefault_ca=issuer\n[issuer]\n"
                f"database={base}/crl-index\nnew_certs_dir={base}\ncertificate={base}/ca.pem\n"
                f"private_key={base}/ca.key\ncrlnumber={base}/crlnumber\n"
                "default_md=sha256\ndefault_crl_days=1\n")
            run("openssl", "ca", "-gencrl", "-config", str(base / "crl.conf"), "-out", str(base / "ca.crl"))
        if args.standalone_lifetime:
            standalone = []
            limited_index = 0 if args.lifetime_role == "responder" else 1
            for index, name in enumerate(("hub", "a")):
                config_path = base / (name + "-standalone.conf")
                other = "a" if index == 0 else "hub"
                config_path.write_text(f"role={'responder' if index == 0 else 'initiator'}\n"
                    f"tun_name={name}0\nlocal_ip=192.0.2.{index+1}\npeer_ip=192.0.2.{2-index}\n"
                    f"control_port=51821\ndata_port=51820\nsession_id=11\nca=ca.pem\n"
                    f"certificate={name}.pem\nprivate_key={name}.key\npeer_pin={pins[other]}\n"
                    f"max_session_age_seconds={3 if index == limited_index else 60}\n" + ("crl=ca.crl\n" if args.crl else ""))
                stream = (report / (name + ".log")).open("w")
                streams.append(stream)
                process = subprocess.Popen(["nsenter", f"--net=/proc/{holders[index].pid}/ns/net", "--",
                    *runtime, str(binary), "secure-tunnel", "--config", str(config_path), "--json"],
                    stdout=stream, stderr=stream, env=clock_environment(index, limited_index))
                processes.append(process)
                standalone.append(process)
                if index == 0:
                    until(lambda: ":51821" in net(0, "ss", "-H", "-uan"), "standalone responder")
            until(lambda: all(any(e["event"] == "tunnel_authenticated" for e in events(name))
                              for name in ("hub", "a")), "standalone authentication")
            authenticated_at = time.monotonic()
            traffic = subprocess.Popen(["nsenter", f"--net=/proc/{holders[1].pid}/ns/net", "--",
                "ping", "-n", "-i", "0.1", "-c", "50", "-W", "1", "10.77.0.1"],
                stdout=subprocess.PIPE, text=True)
            processes.append(traffic)
            if args.suspend_shim:
                time.sleep(0.4)
                resumed_at = resume_after_suspend()
            until(lambda: standalone[limited_index].poll() is not None, "hard lifetime exit", seconds=4)
            assert time.monotonic() - authenticated_at < 3.5
            if args.suspend_shim:
                elapsed = time.monotonic() - resumed_at
                assert elapsed < 1, "standalone retained expired keys after simulated resume"
                (report / "suspend.json").write_text(json.dumps({
                    "simulated_suspend_seconds": 60, "exit_after_resume_seconds": elapsed}, indent=2) + "\n")
            assert standalone[limited_index].returncode == 1
            for process in standalone:
                if process.poll() is None:
                    stop(process)
            output = traffic.communicate(timeout=10)[0]
            (report / "standalone-traffic.txt").write_text(output)
            name = ("hub", "a")[limited_index]
            stopped = [e for e in events(name) if e["event"] == "tunnel_stopped"]
            assert len(stopped) == 1 and stopped[0]["tun_written"] > 0
            assert any(e["event"] == "tunnel_failed" and "lifetime exhausted" in e["detail"] for e in events(name))
            for index, name in enumerate(("hub", "a", "b")):
                net(index, "python3", str(source / "scripts/kryptalink-tun"), "down", name + "0")
                assert not net(index, "ss", "-H", "-uan").strip()
            (report / "result.txt").write_text(f"PASS: standalone {args.lifetime_role} stops with lifetime error despite continuous traffic; cleanup\n")
            print("PASS: standalone hard lifetime under continuous traffic", flush=True)
            return
        hub = launch(0)
        until(lambda: ":51823" in net(0, "ss", "-H", "-uan"), "both responder sockets")
        first, second = launch(1), launch(2)
        until(lambda: sum(e["event"] == "peer_authenticated" for e in events("hub")) >= 2,
              "two concurrent authenticated clients", seconds=20)
        until(lambda: all(any(e["event"] == "peer_authenticated" for e in events(name))
                          for name in ("a", "b")), "client data planes active")
        for process in (hub, first, second):
            fields = dict(line.split(":", 1) for line in Path(f"/proc/{process.pid}/status").read_text().splitlines() if ":" in line)
            assert all(int(fields[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb"))
            assert fields["NoNewPrivs"].strip() == "1"
        if args.revoke_active:
            collector_code = """
import json, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.77.0.1', 53000))
s.settimeout(0.2)
arrivals = []
deadline = time.monotonic() + 13
print('ready', flush=True)
while time.monotonic() < deadline:
    try:
        data, _ = s.recvfrom(2048)
        arrivals.append(time.monotonic())
    except socket.timeout:
        pass
print(json.dumps(arrivals))
"""
            collector = subprocess.Popen(["nsenter", f"--net=/proc/{holders[0].pid}/ns/net", "--",
                "python3", "-c", collector_code], stdout=subprocess.PIPE, text=True)
            processes.append(collector)
            assert collector.stdout.readline().strip() == "ready"
            sender_code = """
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(1200):
    s.sendto(bytes(1000), ('10.77.0.1', 53000))
    time.sleep(0.01)
"""
            sender = subprocess.Popen(["nsenter", f"--net=/proc/{holders[2].pid}/ns/net", "--",
                "python3", "-c", sender_code])
            processes.append(sender)
            time.sleep(0.5)
            run("openssl", "ca", "-config", str(base / "crl.conf"), "-revoke", str(base / "b.pem"))
            run("openssl", "ca", "-gencrl", "-config", str(base / "crl.conf"), "-out", str(base / "replacement.crl"))
            published = time.monotonic()
            (base / "replacement.crl").replace(base / "ca.crl")
            if args.suspend_shim:
                resumed_at = resume_after_suspend()
            arrivals = json.loads(collector.communicate(timeout=20)[0])
            sender.wait(timeout=5)
            assert collector.returncode == 0 and sender.returncode == 0
            assert arrivals, "old session received no traffic before revocation"
            if args.suspend_shim:
                assert max(arrivals) <= resumed_at + 1, "revoked data survived simulated resume"
            else:
                assert any(t > published for t in arrivals), "old session was not exercised after revocation"
            assert max(arrivals) <= published + 6.5, "revoked data survived the hard session deadline"
            assert any(e["event"] == "peer_expired" and e["peer"] == 1 for e in events("hub"))
            assert not any(e["event"] == "peer_expired" for e in events("b")), "test client expired instead of verifier enforcing its deadline"
            assert any(e["event"] == "peer_handshake_failed" and e["peer"] == 1 for e in events("hub"))
            ping(1, "10.77.0.1")
            measurement = {"hard_age_seconds": 6, "client_hard_age_seconds": 60,
                "datagrams_received": len(arrivals), "last_delivery_after_publication_seconds": max(arrivals)-published}
            if args.suspend_shim:
                measurement.update(simulated_suspend_seconds=60,
                    last_delivery_after_resume_seconds=max(arrivals)-resumed_at)
            (report / "revocation.json").write_text(json.dumps(measurement, indent=2) + "\n")
            for process in (first, second, hub): stop(process)
            for index, name in enumerate(("hub", "a", "b")):
                net(index, "python3", str(source / "scripts/kryptalink-tun"), "down", name + "0")
                assert not net(index, "ss", "-H", "-uan").strip()
            (report / "result.txt").write_text("PASS: revoked active client loses delivery at verifier hard age despite continuous sending; other client remains functional; cleanup\n")
            print("PASS: bounded active-session revocation: " + json.dumps(measurement), flush=True)
            return
        if args.periodic_rekey:
            traffic = subprocess.Popen(["nsenter", f"--net=/proc/{holders[2].pid}/ns/net", "--",
                "ping", "-n", "-i", "0.1", "-c", str(max(80, args.rekey_test_interval * 25)), "-W", "2", "10.77.0.1"],
                stdout=subprocess.PIPE, text=True)
            processes.append(traffic)
            output = traffic.communicate(timeout=max(20, args.rekey_test_interval * 3 + 10))[0]
            (report / "periodic-traffic.txt").write_text(output)
            assert traffic.returncode == 0, output
            until(lambda: all(sum(e["event"] == "peer_authenticated" for e in events(name)) >= 3
                              for name in ("a", "b")), "multiple active-session renewals")
            assert not any(e["event"] == "peer_expired" for name in ("hub", "a", "b") for e in events(name))
            for index in (1, 2): ping(index, "10.77.0.1")
            for process in (first, second, hub): stop(process)
            for index, name in enumerate(("hub", "a", "b")):
                net(index, "python3", str(source / "scripts/kryptalink-tun"), "down", name + "0")
                assert not net(index, "ss", "-H", "-uan").strip()
            (report / "result.txt").write_text("PASS: repeated rekey with active counterparts and no idle expiry; traffic resumes; cleanup\n")
            print("PASS: repeated active-session rekey without idle expiry", flush=True)
            return
        # Launch both clients' ping streams concurrently to exercise shared TUN dispatch.
        pings = [subprocess.Popen(["nsenter", f"--net=/proc/{holders[i].pid}/ns/net", "--", "ping", "-n",
            "-c", "3", "-i", "0.1", "-W", "2", "10.77.0.1"], stdout=subprocess.PIPE, text=True) for i in (1, 2)]
        for process in pings:
            output = process.communicate(timeout=10)[0]
            assert process.returncode == 0 and "0% packet loss" in output, output
            ping_outputs.append(output)
        for index in (1, 2): ping(index, "10.77.0.1")
        for destination in ("10.77.0.2", "10.77.0.3"): ping(0, destination)
        print("PASS: concurrent clients and bidirectional maximum-MTU traffic", flush=True)
        # Measure delivery through the complete TUN/UDP/encryption path.
        receiver_code = """
import json, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.77.0.1', 53000))
s.settimeout(1)
seen = set()
first = last = None
print('ready', flush=True)
while True:
    try:
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        break
    if len(data) != 1000:
        raise RuntimeError('unexpected benchmark payload size')
    now = time.monotonic()
    first = now if first is None else first
    last = now
    seen.add(int.from_bytes(data[:4], 'big'))
elapsed = max((last - first) if first is not None else 0, 0.000001)
print(json.dumps({'sent': 5000, 'received': len(seen), 'loss_percent': (5000-len(seen))/50,
                  'receive_window_seconds': elapsed, 'payload_mbps': len(seen)*8000/elapsed/1e6}))
"""
        receiver = subprocess.Popen(["nsenter", f"--net=/proc/{holders[0].pid}/ns/net", "--",
            "python3", "-c", receiver_code], stdout=subprocess.PIPE, text=True)
        processes.append(receiver)
        assert receiver.stdout.readline().strip() == "ready"
        sender_code = """
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for sequence in range(5000):
    s.sendto(sequence.to_bytes(4, 'big') + bytes(996), ('10.77.0.1', 53000))
    time.sleep(0.0001)
"""
        net(1, "python3", "-c", sender_code)
        measurement = json.loads(receiver.communicate(timeout=10)[0])
        assert receiver.returncode == 0 and measurement["received"] > 0
        (report / "network-benchmark.json").write_text(json.dumps(measurement, indent=2) + "\n")
        print("Measured TUN delivery: " + json.dumps(measurement), flush=True)
        previous = sum(e["event"] == "peer_authenticated" for e in events("hub"))
        client_previous = {name: sum(e["event"] == "peer_authenticated" for e in events(name))
                           for name in ("a", "b")}
        until(lambda: sum(e["event"] == "peer_expired" for e in events("hub")) >= 2,
              "idle session expiry", seconds=12)
        until(lambda: sum(e["event"] == "peer_authenticated" for e in events("hub")) >= previous + 2,
              "fresh sessions after expiry", seconds=25)
        until(lambda: all(sum(e["event"] == "peer_authenticated" for e in events(name)) > client_previous[name]
                          for name in ("a", "b")), "fresh client data planes active")
        ping(1, "10.77.0.1")
        ping(2, "10.77.0.1")
        print("PASS: idle expiry, fresh authenticated sessions and traffic", flush=True)
        stop(first)
        # A's failure/reconnect must not prevent B from forwarding packets.
        ping(2, "10.77.0.1")
        continuous_log = (report / "b-continuous.log").open("w")
        streams.append(continuous_log)
        continuous = subprocess.Popen(["nsenter", f"--net=/proc/{holders[2].pid}/ns/net", "--",
            "ping", "-n", "-i", "0.25", "-W", "2", "10.77.0.1"], stdout=continuous_log, stderr=continuous_log)
        processes.append(continuous)
        (base / "a-attack.conf").write_text((base / "a.conf").read_text().replace(
            "certificate=a.pem", "certificate=b.pem").replace("private_key=a.key", "private_key=b.key"))
        failed_before = sum(e["event"] == "peer_handshake_failed" and e["peer"] == 0 for e in events("hub"))
        auth_before = sum(e["event"] == "peer_authenticated" and e["peer"] == 0 for e in events("hub"))
        attacker = launch(1, attack=True)
        until(lambda: sum(e["event"] == "peer_handshake_failed" and e["peer"] == 0 for e in events("hub")) > failed_before,
              "cross-client certificate rejection", seconds=30)
        assert sum(e["event"] == "peer_authenticated" and e["peer"] == 0 for e in events("hub")) == auth_before
        ping(2, "10.77.0.1")
        stop(attacker)
        print("PASS: another client's certificate cannot authenticate as A; B stays active", flush=True)
        previous = sum(e["event"] == "peer_authenticated" and e["peer"] == 0 for e in events("hub"))
        client_previous = sum(e["event"] == "peer_authenticated" for e in events("a"))
        first = launch(1)
        until(lambda: sum(e["event"] == "peer_authenticated" and e["peer"] == 0 for e in events("hub")) > previous,
              "client reconnect", seconds=30)
        until(lambda: sum(e["event"] == "peer_authenticated" for e in events("a")) > client_previous,
              "reconnected client data plane active")
        ping(1, "10.77.0.1")
        ping(2, "10.77.0.1")
        print("PASS: client reconnect while the other client continues forwarding", flush=True)
        continuous.send_signal(signal.SIGINT)
        continuous.wait(timeout=5)
        continuous_log.flush()
        continuous_output = (report / "b-continuous.log").read_text()
        assert continuous.returncode == 0 and ", 0% packet loss" in continuous_output, continuous_output
        for process in (first, second, hub): stop(process)
        for index, name in enumerate(("hub", "a", "b")):
            net(index, "python3", str(source / "scripts/kryptalink-tun"), "down", name + "0")
            assert not any(link["ifname"] == name + "0" for link in json.loads(net(index, "ip", "-json", "link", "show")))
            assert not net(index, "ss", "-H", "-uan").strip()
        (report / "result.txt").write_text("PASS: concurrent clients, max MTU, zero capabilities, idle expiry, cross-client certificate rejection, reconnect, cleanup\n")
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for stream in streams: stream.close()
        for holder in holders:
            holder.terminate()
            holder.wait()
        assert base.parent == Path(tempfile.gettempdir()) and base.name.startswith("kryptalink-hub-lab-")
        shutil.rmtree(base)
        (report / "traffic.txt").write_text("\n".join(ping_outputs))
        print(f"Evidence: {report}", flush=True)


if __name__ == "__main__":
    main()
