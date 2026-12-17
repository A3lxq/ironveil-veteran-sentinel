# Ironveil Systems -- Sentinel

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The seventh box of **Ironveil Systems**,
an 8-tier reverse-engineering/cryptography game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service (`sentineld`) that authenticates
privileged commands to field-radio units with HMAC-SHA256 -- the right
primitive, used the right way, over the right thing. The flaw isn't
the cipher, it's the five lines of C sitting next to it: the code that
checks a submitted signature against the real one is a plain,
early-exit, byte-by-byte comparison (think a hand-written `==` loop,
or `memcmp`/`strcmp`), **not** a constant-time compare (OpenSSL's
`CRYPTO_memcmp()`, Python's `hmac.compare_digest()`, etc.). Because the
comparison returns the instant it finds a mismatch, a correct leading
byte costs measurably more wall-clock time than a wrong one. Measured
carefully enough, across enough repeated samples to beat scheduling
noise, that timing difference lets an attacker forge a **valid
signature for a message of their own choosing**, one byte at a time,
256 tries per byte -- without the signing key ever being read,
guessed, or brute-forced as a whole. This is a real, well-known
vulnerability class (timing side channels in MAC/token comparison).

Reverse-engineer the stripped binary (`objdump`/Ghidra/radare2, or just
`strings`) to confirm the service really does use HMAC-SHA256 and that
its signature check is a naive early-exit compare rather than a
constant-time one, and to recover the two privileged command names the
service recognizes. Then run the real timing attack yourself against
the live service (`scripts/timing_attack.py` is a worked reference, not
a black-box solver you can run blind without understanding the attack)
to forge a valid signature first for a low-stakes self-test command,
then for the real privileged command that leaks an operator credential.
Use that credential for an SSH foothold, then a sudo/GTFOBins (`find`)
privilege escalation. 10 real flags, no decoys.

## A deliberate, disclosed realism tradeoff

A real early-exit byte comparison on modern hardware runs in low tens
of nanoseconds per iteration -- enough to be a genuine, exploitable
timing side channel in the real world (this is a known, named
vulnerability class), but too fast to reliably distinguish over an
actual socket, even on loopback, without extremely heroic statistics
that would make this box more about fighting measurement noise than
about understanding and executing the attack.

`sentineld`'s signature-comparison loop (`verify_signature()` in
`docker/sentineld.c`) therefore charges a fixed, deliberate ~3ms delay
to every byte it visits, framed in-universe as the cost model of a
memory-constrained embedded field radio with no hardware crypto
acceleration. **This is the only thing dramatized about the
vulnerability.** The comparison is still genuinely non-constant-time,
the early exit is still genuinely a real bug, and the attack technique
(`scripts/timing_attack.py`) is the real, unmodified byte-at-a-time
timing-forge attack -- min-aggregated across repeated samples per
candidate, exactly as you'd run it against a real target with a
smaller but real timing gap. We're choosing to state this plainly
rather than bury it: the delay makes the signal reliably measurable in
a CTF setting; it does not change what vulnerability you're exploiting
or how you exploit it.

> "HMAC-SHA256 is the right primitive." -- see [`STORY.md`](STORY.md)
> for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/sentineld.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-veteran-sentinel/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-veteran-sentinel:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7444:7444 -p 22:22 \
    ctf-boxes/ironveil-veteran-sentinel:latest
```

You'll need a disassembler (Ghidra, radare2) or `objdump -d`/`-s` (and
plain `strings`) to confirm the scheme is HMAC-SHA256 with a naive,
non-constant-time comparison, and to recover the `SENTINEL-SELFTEST`
and `DUMP-CRED` command names, plus a way to run the real timing attack
(`scripts/timing_attack.py` as a worked reference, or your own) against
the live `EXEC <message> <sig_hex>` command -- no cryptanalysis of
HMAC itself, just a careful, statistically honest byte-at-a-time
timing forge against a live service.

```bash
python3 scripts/timing_attack.py <host> 7444 SENTINEL-SELFTEST
python3 scripts/timing_attack.py <host> 7444 DUMP-CRED
```

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
