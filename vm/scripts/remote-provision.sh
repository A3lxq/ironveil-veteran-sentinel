#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# sentineld.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Early-Exit-Oops!7"  # fixed/narrative -- same value the forged DUMP-CRED command leaks (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems Sentinel relay service..."

echo "== apt-get update (tolerates the occasional transient mirror hiccup already handled by provision.sh) =="
sudo apt-get update -qq

echo "== Compiling sentineld =="
sudo gcc -O2 -o /opt/sentineld /tmp/sentineld.c -lssl -lcrypto
sudo strip /opt/sentineld

echo "== Binary-patching flag 2 into the compiled sentineld =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/sentineld", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/sentineld", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/sentineld

echo "== svc_sentinel account (also the SSH foothold) =="
sudo id -u svc_sentinel >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_sentinel
echo "svc_sentinel:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_sentinel's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_sentinel"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Flagged this to the crypto team again: sentineld's signature check on
  EXEC is a plain byte-by-byte compare that returns the instant it sees
  a mismatch. That is NOT CRYPTO_memcmp(). A correct leading byte costs
  measurably more wall-clock time than a wrong one, so with enough
  samples per guess you can forge a valid signature for ANY message,
  one byte at a time, 256 tries per byte, without the key. Lead
  engineer's reply: "HMAC-SHA256 is the right primitive." It is. That's
  never been the question.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  rotated Sentinel logs without bugging ops for root. Never got around
  to asking for anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_sentinel:svc_sentinel "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'find' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/sentinel_ops.log >/dev/null <<EOF
[ops] sentineld's EXEC signature check is still a naive early-exit compare
[ops] forged SENTINEL-SELFTEST and DUMP-CRED signatures via pure timing, no key ever read
[ops] svc_sentinel password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/sentinel_ops.log
sudo chmod 600 /var/log/sentinel_ops.log

echo "== sudoers: svc_sentinel may run 'find' as root, no password =="
echo "svc_sentinel ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/svc_sentinel >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_sentinel

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
Broadcast's finding was a correct primitive used wrong at the protocol
level (e=3, no padding, reused plaintext). Sentinel is a different
failure mode entirely: HMAC-SHA256 is the right primitive, used
correctly as a MAC -- and the verification code built around it still
leaks the entire signature through timing, one byte at a time, because
whoever wrote the comparison loop reached for "==" instead of a
constant-time compare. No cryptanalysis of HMAC itself was needed or
possible here; the key was never recovered, never brute-forced, never
guessed. A valid signature for an attacker-chosen message was forged
purely by measuring how long the daemon took to say "no." That is the
whole attack. "HMAC-SHA256 is the right primitive" was never in
dispute, and it was never the vulnerability.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for sentineld =="
sudo tee /etc/systemd/system/sentineld.service >/dev/null <<EOF
[Unit]
Description=Ironveil Sentinel secure-comms command relay daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/sentineld
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable sentineld
sudo systemctl restart sentineld

echo "== Enabling SSH password auth for svc_sentinel only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-sentinel-password-auth.conf >/dev/null <<'EOF'
Match User svc_sentinel
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-sentinel-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
