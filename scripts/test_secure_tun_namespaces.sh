#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && $2 != --packaged ) ]]; then
    echo "Usage: $0 <secure-build-kryptalink-binary> [--packaged]" >&2
    exit 2
fi
probe=$(realpath -- "$1")
helper=$(realpath -- "${KRYPTALINK_TUN_HELPER:-$(dirname -- "$0")/kryptalink-tun}")
packaged=${2:-}
test -x "$probe"
for tool in unshare nsenter ip ping ss sysctl openssl python3; do
    command -v "$tool" >/dev/null || { echo "Required test tool missing: $tool" >&2; exit 1; }
done
if [[ -n $packaged ]]; then
    command -v setpriv >/dev/null || { echo 'Required test tool missing: setpriv' >&2; exit 1; }
fi

# All sockets, routes, addresses and TUN devices live in these disposable namespaces.
unshare --user --map-root-user --net --mount --fork bash -s -- "$probe" "$helper" "$packaged" <<'NAMESPACE'
set -euo pipefail
umask 077
probe=$1
helper=$2
packaged=$3
runtime=()
if [[ -n $packaged ]]; then
    runtime=(setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs)
fi
test_dir=$(mktemp -d)
holders=()
peers=()
relay_pid=
cleanup() {
    local exit_status=$?
    if (( exit_status != 0 )); then
        for log in "$test_dir/a.log" "$test_dir/b.log" "$test_dir/relay.log"; do
            if [[ -f $log ]]; then
                printf '%s\n' "$log" >&2
                tail -n 15 -- "$log" >&2
            fi
        done
    fi
    for pid in "${peers[@]}" "${holders[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    if [[ -n $relay_pid ]]; then
        kill -TERM "$relay_pid" 2>/dev/null || true
        wait "$relay_pid" 2>/dev/null || true
    fi
    find "$test_dir" -maxdepth 1 -type f -delete
    rmdir -- "$test_dir"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=KryptaLink-namespace-CA \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$test_dir/ca.key" -out "$test_dir/ca.pem" 2>/dev/null
for role in a b; do
    openssl req -new -newkey rsa:2048 -noenc -subj "/CN=namespace-$role" \
        -keyout "$test_dir/$role.key" -out "$test_dir/$role.csr" 2>/dev/null
    openssl x509 -req -days 1 -in "$test_dir/$role.csr" -CA "$test_dir/ca.pem" \
        -CAkey "$test_dir/ca.key" -CAcreateserial -out "$test_dir/$role.pem" 2>/dev/null
done
pin() { openssl x509 -in "$test_dir/$1.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :; }
a_pin=$(pin a)
b_pin=$(pin b)

in_net() { local pid=$1; shift; nsenter --net="/proc/$pid/ns/net" -- "$@"; }
parent_net=$(readlink /proc/self/ns/net)
for side in a b; do
    unshare --net sleep 120 &
    holders+=("$!")
    holder=$!
    for ((i=0; i<50; ++i)); do
        if [[ $(readlink "/proc/$holder/ns/net") != "$parent_net" ]]; then
            break
        fi
        sleep 0.02
    done
    [[ $(readlink "/proc/$holder/ns/net") != "$parent_net" ]]
    if [[ $side == a ]]; then
        subnet=192.0.2
    else
        subnet=198.51.100
    fi
    ip link add "relay-$side" type veth peer name "peer-$side"
    ip address add "$subnet.1/24" dev "relay-$side"
    ip link set "relay-$side" up
    ip link set "peer-$side" netns "$holder"
    in_net "$holder" ip link set lo up
    in_net "$holder" ip address add "$subnet.2/24" dev "peer-$side"
    in_net "$holder" ip link set "peer-$side" up
done

# Forward DTLS unchanged. For each type-5 record, deliver an altered tag,
# the original, and the original again. The relay addresses are lab-only.
python3 -u - >"$test_dir/relay.log" 2>&1 <<'PYTHON' &
import selectors
import socket

networks = ("192.0.2", "198.51.100")
selector = selectors.DefaultSelector()
sockets = {}
for index, prefix in enumerate(networks):
    for port in (51820, 51821):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((prefix + ".1", port))
        sockets[index, port] = sock
        selector.register(sock, selectors.EVENT_READ, (index, port))

print("relay ready")
while True:
    for key, _ in selector.select():
        index, port = key.data
        payload, origin = key.fileobj.recvfrom(65535)
        if origin != (networks[index] + ".2", port):
            continue
        other = 1 - index
        out = sockets[other, port]
        target = (networks[other] + ".2", port)
        if port == 51820:
            if not payload.startswith(b"KRTL\x01\x05") or len(payload) <= 44:
                raise RuntimeError("non-encrypted data-plane datagram")
            out.sendto(payload[:-1] + bytes((payload[-1] ^ 1,)), target)
        out.sendto(payload, target)
        if port == 51820:
            out.sendto(payload, target)
PYTHON
relay_pid=$!

wait_for_log() {
    local process=$1 pattern=$2 log=$3
    for ((attempt=0; attempt<220; ++attempt)); do
        if grep -Fq -- "$pattern" "$log"; then
            return 0
        fi
        kill -0 "$process" 2>/dev/null || return 1
        sleep 0.05
    done
    return 1
}
wait_for_log "$relay_pid" 'relay ready' "$test_dir/relay.log"

if [[ -n $packaged ]]; then
    for index in 0 1; do
        if in_net "${holders[index]}" python3 "$helper" up krypta0 invalid-address root 2>/dev/null; then
            exit 1
        fi
        in_net "${holders[index]}" python3 "$helper" up krypta0 "10.77.0.$((index + 1))/30" root
        # Refuse an existing interface instead of changing its configuration.
        if in_net "${holders[index]}" python3 "$helper" up krypta0 10.78.0.1/30 root 2>/dev/null; then
            exit 1
        fi
    done
fi
nsenter --net="/proc/${holders[1]}/ns/net" -- "${runtime[@]}" "$probe" secure-tunnel responder krypta0 \
    198.51.100.2 198.51.100.1 51821 51820 6 "$test_dir/ca.pem" \
    "$test_dir/b.pem" "$test_dir/b.key" "$a_pin" >"$test_dir/b.log" 2>&1 &
peers+=("$!")
for ((attempt=0; attempt<100; ++attempt)); do
    if in_net "${holders[1]}" ss -H -uan sport = :51821 | grep -q ':51821'; then
        break
    fi
    kill -0 "${peers[0]}"
    sleep 0.02
done
printf '%s\n' 'role=initiator' 'tun_name=krypta0' 'local_ip=192.0.2.2' \
    'peer_ip=192.0.2.1' 'control_port=51821' 'data_port=51820' 'session_id=6' \
    'ca=ca.pem' 'certificate=a.pem' 'private_key=a.key' "peer_pin=$b_pin" \
    >"$test_dir/a.conf"
nsenter --net="/proc/${holders[0]}/ns/net" -- "${runtime[@]}" "$probe" secure-tunnel --config \
    "$test_dir/a.conf" --json >"$test_dir/a.log" 2>&1 &
peers+=("$!")
wait_for_log "${peers[0]}" 'Secure tunnel authenticated' "$test_dir/b.log"
wait_for_log "${peers[1]}" '"event":"tunnel_authenticated"' "$test_dir/a.log"
if [[ -n $packaged ]]; then
    for pid in "${peers[@]}"; do
        python3 - "$pid" <<'PYTHON'
from pathlib import Path
import sys
status = Path(f"/proc/{sys.argv[1]}/status").read_text()
for field in ("CapEff:", "CapPrm:", "CapBnd:", "CapAmb:"):
    assert next(line.split()[1] for line in status.splitlines()
                if line.startswith(field)) == "0000000000000000"
assert "NoNewPrivs:\t1" in status
PYTHON
    done
    echo 'Both forwarding processes have zero capabilities and NoNewPrivs=1.'
fi

for index in 0 1; do
    [[ -z $packaged ]] || continue
    holder=${holders[index]}
    in_net "$holder" sysctl -q -w net.ipv6.conf.krypta0.disable_ipv6=1
    in_net "$holder" ip address add "10.77.0.$((index + 1))/30" dev krypta0
    in_net "$holder" ip link set krypta0 mtu 1384 up
done

echo 'A to B (three ordinary pings and one at MTU)'
in_net "${holders[0]}" ping -n -c 3 -W 2 10.77.0.2
in_net "${holders[0]}" ping -n -c 1 -W 2 -M do -s 1356 10.77.0.2
echo 'B to A (three ordinary pings and one at MTU)'
in_net "${holders[1]}" ping -n -c 3 -W 2 10.77.0.1
in_net "${holders[1]}" ping -n -c 1 -W 2 -M do -s 1356 10.77.0.1
for role in a b; do
    for ((attempt=0; attempt<50; ++attempt)); do
        drops=$(grep -c 'rejected-protected-packet' "$test_dir/$role.log" || true)
        if (( drops >= 16 )); then
            break
        fi
        sleep 0.02
    done
done
kill -TERM "${peers[@]}"
for pid in "${peers[@]}"; do wait "$pid"; done
peers=()

echo 'Peer a'
python3 - "$test_dir/a.log" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="ascii") as log:
    events = [json.loads(line) for line in log]
assert events[0] == {"event": "tunnel_authenticated", "interface": "krypta0",
                     "data_port": 51820, "session_id": "6", "mtu": 1384}
assert events[1:-1] == [
    {"event": "packet_dropped", "reason": "rejected-protected-packet"}
] * 16
expected = {"event": "tunnel_stopped", "tun_read": 8, "frames_sent": 8,
            "frames_received": 24, "tun_written": 8, "dropped_tun": 0,
            "dropped_peer": 16}
assert all(events[-1][field] == value for field, value in expected.items())
print(json.dumps(events[-1]))
PYTHON
echo 'Peer b'
grep '^Tunnel stopped:' "$test_dir/b.log"
grep -Eq '^Tunnel stopped: tun-read=8 frames-sent=8 frames-received=24 tun-written=8 dropped-tun=0 dropped-peer=16$' \
    "$test_dir/b.log"
for holder in "${holders[@]}"; do
    if [[ -n $packaged ]]; then
        in_net "$holder" python3 "$helper" down krypta0
        in_net "$holder" python3 "$helper" down krypta0
        if in_net "$holder" python3 "$helper" down lo 2>/dev/null; then
            echo 'Helper accepted an unmanaged interface' >&2
            exit 1
        fi
    fi
    if in_net "$holder" ip link show dev krypta0 2>/dev/null; then
        echo 'TUN interface remained after shutdown' >&2
        exit 1
    fi
    [[ -z $(in_net "$holder" ss -H -uan sport = :51820 or sport = :51821) ]]
done
echo 'Both TUN interfaces and peer UDP sockets were removed.'
NAMESPACE
