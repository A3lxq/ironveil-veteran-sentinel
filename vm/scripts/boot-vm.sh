#!/usr/bin/env bash
# boot-vm.sh — starts this box's VM in the background, host-only
# networking (QEMU user-mode NAT). SSH (for build/provisioning) and
# sentineld's own port are both forwarded to the host -- the timing
# attack is far less painful to drive directly from the host (plain
# python3, precise perf_counter_ns timing) than through an SSH-wrapped
# heredoc, which would add its own unpredictable latency on top of the
# signal we're trying to measure. Purely a build/test-rig convenience;
# the exported OVA's real networking is whatever the importing
# hypervisor is configured with (see vm/README.md).
set -euo pipefail
cd "$(dirname "$0")/.."

DISK="disks/iv-veteran-sentinel.qcow2"
SEED="seed/seed.img"
PIDFILE="disks/vm.pid"
MONITOR="disks/monitor.sock"
LOG="logs/vm-console.log"
SSH_PORT=2227
SVC_PORT=7444

if [ ! -f "$DISK" ] || [ ! -f "$SEED" ]; then
  echo "Missing $DISK or $SEED. Run ./scripts/create-disk.sh first." >&2
  exit 1
fi

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "VM already running (pid $(cat "$PIDFILE"))." >&2
  exit 1
fi

mkdir -p logs

ACCEL="tcg"
if sg kvm -c 'test -r /dev/kvm -a -w /dev/kvm' 2>/dev/null; then
  ACCEL="kvm"
fi
echo "Using acceleration: $ACCEL"

BOOT_CMD=(qemu-system-x86_64
  -name iv-veteran-sentinel
  -machine type=q35,accel=$ACCEL
  -cpu max
  -m 1024
  -smp 2
  -drive file="$DISK",if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap
  -drive file="$SEED",if=virtio,format=raw
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$SVC_PORT-:$SVC_PORT
  -device virtio-net-pci,netdev=net0
  -display none
  -serial file:"$LOG"
  -monitor unix:"$MONITOR",server,nowait
  -pidfile "$PIDFILE"
  -daemonize
)

if [ "$ACCEL" = "kvm" ]; then
  sg kvm -c "$(printf '%q ' "${BOOT_CMD[@]}")"
else
  "${BOOT_CMD[@]}"
fi

echo "VM starting (pid $(cat "$PIDFILE"))."
echo "Console log: vm/$LOG"
echo "SSH (build/provisioning only): ssh -i keys/ctfbuilder_ed25519 -p $SSH_PORT ctfbuilder@127.0.0.1"
echo "Sentinel (sentineld, forwarded for build/test): 127.0.0.1:$SVC_PORT"
echo "Stop with: ./scripts/stop-vm.sh"
