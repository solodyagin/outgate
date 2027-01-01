#!/usr/bin/env bash
# Runs only in the isolated VM controller container.
set -euo pipefail
export LC_ALL=C
transport=$1
rtt_ms=$2
delay_ms=$((rtt_ms / 2))
lab=/lab
rootfs=$lab/rootfs
mkdir -p "$rootfs"/{dev,proc,sys,run,tmp,root,boot,lab}
chmod 1777 "$rootfs/tmp"
cp -a /usr /etc /bin /sbin /lib /lib64 "$rootfs/"
rm -f "$rootfs/etc/nologin"
# The guest permits public-key authentication only. The temporary guests have
# no route outside the controller bridge.
sed -i 's/^root:[^:]*/root:/' "$rootfs/etc/shadow"
cp -a /inputs/bin /inputs/milestone_{e2e,rollout_load,remote_gateway}.py "$rootfs/lab/"

umask 077
for role in gateway replicas controller peer; do
    ssh-keygen -q -t ed25519 -N '' -f "$lab/$role-key"
done
install -m 600 "$lab/peer-key" "$rootfs/lab/peer-key"
for role in gateway replicas; do
    install -m 600 "$lab/$role-key" "$rootfs/lab/$role-host-key"
    cat > "$rootfs/lab/$role-sshd.conf" <<CONFIG
HostKey /lab/$role-host-key
AuthorizedKeysFile /lab/$role-authorized
PermitRootLogin prohibit-password
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
DisableForwarding yes
CONFIG
done
cat "$lab/controller-key.pub" "$lab/peer-key.pub" > "$rootfs/lab/gateway-authorized"
cp "$lab/controller-key.pub" "$rootfs/lab/replicas-authorized"
for address in 10.203.0.1 10.203.0.2; do
    role=gateway
    [[ $address == 10.203.0.1 ]] || role=replicas
    printf '%s %s\n' "$address" "$(cat "$lab/$role-key.pub")"
done > "$lab/known_hosts"
install -m 600 "$lab/known_hosts" "$rootfs/lab/known_hosts"
cat > "$rootfs/lab/peer-ssh.conf" <<'CONFIG'
Host outgate-gateway
    HostName 10.203.0.1
    User root
    IdentityFile /lab/peer-key
    IdentitiesOnly yes
    UserKnownHostsFile /lab/known_hosts
    StrictHostKeyChecking yes
    BatchMode yes
    ConnectTimeout 3
CONFIG
cat > "$rootfs/lab/init" <<'GUEST'
#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case " $(cat /proc/cmdline) " in
    *" outgate_role=gateway "*) role=gateway; address=10.203.0.1 ;;
    *" outgate_role=replicas "*) role=replicas; address=10.203.0.2 ;;
    *) exit 1 ;;
esac
hostname "outgate-$role"
modprobe virtio_net
ip link set lo up
ip address add "$address/29" dev eth0
ip link set eth0 up
mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e -f "/lab/$role-sshd.conf"
GUEST
chmod 755 "$rootfs/lab/init"

truncate -s 2G "$lab/root.ext4"
mkfs.ext4 -q -d "$rootfs" "$lab/root.ext4"
kernel=$(find /boot -name 'vmlinuz-*' -print -quit)
initrd=$(find /boot -name 'initrd.img-*' -print -quit)
test -s "$kernel" && test -s "$initrd"

ip link add labbridge type bridge
ip address add 10.203.0.3/29 dev labbridge
ip link set labbridge up
pids=()
finish() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
}
trap finish EXIT
for role in gateway replicas; do
    ip tuntap add "$role" mode tap
    ip link set "$role" master labbridge
    ip link set "$role" up
    tc qdisc replace dev "$role" root netem delay "${delay_ms}ms"
    qemu-img create -q -f qcow2 -F raw -b "$lab/root.ext4" "$lab/$role.qcow2"
    qemu-system-x86_64 -accel tcg -cpu max -smp 2 -m 768 -display none -monitor none -serial "file:$lab/$role.log" \
        -no-reboot -kernel "$kernel" -initrd "$initrd" \
        -append "root=/dev/vda rw panic=1 console=ttyS0 net.ifnames=0 init=/lab/init outgate_role=$role" \
        -drive "file=$lab/$role.qcow2,if=virtio,format=qcow2" \
        -netdev "tap,id=network,ifname=$role,script=no,downscript=no" \
        -device "virtio-net-pci,netdev=network,mac=52:54:00:01:02:0$(( ${#pids[@]} + 1 ))"         > "$lab/$role-qemu.log" 2>&1 &
    pids+=("$!")
done

connect() {
    local host=$1
    shift
    ssh -F /dev/null -T -i "$lab/controller-key" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o ConnectTimeout=2 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$lab/known_hosts" \
        "root@$host" "$@"
}
for address in 10.203.0.1 10.203.0.2; do
    ready=false
    for _ in {1..60}; do
        if connect "$address" true 2>/dev/null; then ready=true; break; fi
        sleep 1
    done
    if [[ $ready != true ]]; then
        tail -n 60 "$lab/gateway.log" "$lab/replicas.log" "$lab/"*-qemu.log >&2
        exit 1
    fi
done

gateway_boot=$(connect 10.203.0.1 cat /proc/sys/kernel/random/boot_id)
replicas_boot=$(connect 10.203.0.2 cat /proc/sys/kernel/random/boot_id)
test -n "$gateway_boot" && test -n "$replicas_boot" && test "$gateway_boot" != "$replicas_boot"
printf 'Separate Linux guest kernels verified. Each direction has %s ms delay on the receiving TAP.\n' "$delay_ms"
tc qdisc show dev gateway
tc qdisc show dev replicas
measure_rtt() {
    local rtt
    rtt=$(connect 10.203.0.2 ping -n -c 9 -i .3 -W 2 10.203.0.1)
    printf '%s\n' "$rtt"
    printf '%s\n' "$rtt" | awk '
        / time=/ { split($0, values, "time="); print values[2] + 0 }
    ' | sort -n | awk -v target="$rtt_ms" '
        NR == 5 {median = $1}
        END {
            printf "ICMP median RTT %.2f ms (9 probes)\n", median
            if (NR != 9 || median < target - 1 || median > target + 20) exit 1
        }
    '
}
# Populate the neighbor caches before measuring RTT.
connect 10.203.0.2 ping -n -q -c 4 -i .3 -W 2 10.203.0.1 >/dev/null
if ! measure_rtt; then
    printf 'RTT outside the calibration range. Waiting for the guests to settle before a second measurement.\n' >&2
    sleep 5
    measure_rtt
fi
rollout_status=0
connect 10.203.0.2 python3 -B /lab/milestone_e2e.py --binary-dir /lab/bin \
    --gateway-ssh-config /lab/peer-ssh.conf --mixed-upload --rollout-upload-replica "$transport" --rollout-load ||
    rollout_status=$?
rtt_status=0
measure_rtt || rtt_status=$?
if (( rollout_status != 0 )); then
    exit "$rollout_status"
fi
exit "$rtt_status"
