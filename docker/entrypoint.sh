#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Early-Exit-Oops!7"  # fixed/narrative -- same value the forged DUMP-CRED command leaks

echo "[*] Initializing Ironveil Systems Sentinel relay service..."

# --- Binary-patch flag 2 into the compiled sentineld, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/sentineld

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_sentinel &>/dev/null; then
    useradd -m -s /bin/bash svc_sentinel
fi
echo "svc_sentinel:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_sentinel's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_sentinel"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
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
chown -R svc_sentinel:svc_sentinel "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'find' GTFOBins trick before --
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/sentinel_ops.log
[ops] sentineld's EXEC signature check is still a naive early-exit compare
[ops] forged SENTINEL-SELFTEST and DUMP-CRED signatures via pure timing, no key ever read
[ops] svc_sentinel password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/sentinel_ops.log
chmod 600 /var/log/sentinel_ops.log

# --- sudoers: svc_sentinel may run 'find' as root, no password -------
cat << 'EOF' > /etc/sudoers.d/svc_sentinel
svc_sentinel ALL=(ALL) NOPASSWD: /usr/bin/find
EOF
chmod 440 /etc/sudoers.d/svc_sentinel

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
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
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A
service ssh start
exec /opt/sentineld
