/*
 * sentineld -- Ironveil Systems "Sentinel" secure-comms protocol relay
 * daemon, v1. Rolled in-house, same as everything else here: every
 * privileged command sent to a Sentinel field unit must be accompanied
 * by a signature over the command, so a unit can confirm the command
 * really came from an authorized console and not from whoever is on
 * the same radio channel.
 *
 * The crypto team's reasoning (straight from the design doc Wren
 * pulled during the audit): "We use HMAC-SHA256, the same primitive
 * everyone recommends over a raw hash. The signature either matches or
 * it doesn't -- there's nothing to attack." That's true about HMAC
 * itself as a MAC construction. It is not true about how this unit
 * *checks* a submitted signature against the real one.
 *
 * The verification in verify_signature() below walks the submitted
 * signature and the real one byte by byte and returns the instant it
 * finds a mismatch -- ordinary C comparison code, the kind every
 * tutorial writes first. It is NOT OpenSSL's CRYPTO_memcmp() (or any
 * other constant-time compare). That means a correct leading byte
 * costs measurably more wall-clock time than an incorrect one, because
 * the loop runs one iteration further before giving up. An attacker
 * who can measure that difference can recover a VALID signature for
 * ANY message of their choosing, one byte at a time, trying up to 256
 * values per byte and keeping whichever one is slowest -- without ever
 * learning the signing key itself. This is a real, well-known
 * vulnerability class (timing side channels in MAC/signature
 * comparison -- see e.g. the historical "keyczar"/Python `hmac.compare
 * _digest` advisories, or constant-time string-compare CVEs in web
 * frameworks that check session cookies/webhook signatures the same
 * naive way).
 *
 * One more thing that is NOT fiction-only hand-waving: a real
 * early-exit byte compare on modern hardware runs in low tens of
 * nanoseconds per iteration -- far too fast to reliably distinguish
 * over a real socket, even on loopback, without heroic statistics.
 * Sentinel field units are described in-universe as memory-constrained
 * embedded radios with no hardware crypto acceleration; verify_signature()
 * below charges a fixed, deliberate per-byte delay (SENTINEL_BYTE_DELAY_NS)
 * to every byte it visits, modeling that slow embedded comparison
 * honestly rather than papering over real-hardware noise. The
 * vulnerability -- non-constant-time comparison -- and the attack
 * technique against it are both completely unmodified; only the
 * per-byte cost is dramatized so the signal is reliably measurable.
 * See this repo's README for the honest writeup of that tradeoff.
 *
 * CTF_SECRET/CTF_BOX_ID are read once at startup and used to derive
 * flags via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 * SENTINEL_KEY is a SEPARATE, randomly generated signing key -- the
 * one the timing attack must forge a signature under without ever
 * learning it. It has nothing to do with CTF_SECRET.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define PORT 7444
#define SIG_LEN 8          /* truncated HMAC-SHA256 signature length, bytes */
#define SIG_HEX_LEN (SIG_LEN * 2)
#define KEY_LEN 32

/* Deliberate per-byte delay charged by verify_signature(), modeling a
 * slow, memory-constrained embedded radio unit with no hardware crypto
 * acceleration -- see the big comment above. This is what makes the
 * real timing side channel measurable over a real socket; it does not
 * change the vulnerability (non-constant-time comparison) or the
 * attack technique (byte-at-a-time timing forge) in any way. */
#define SENTINEL_BYTE_DELAY_NS 3000000L  /* 3ms per byte visited */

/* Fixed/narrative -- the SAME value the DUMP-CRED privileged command
 * leaks out once a player forges a valid signature for it. entrypoint.sh
 * sets this exact Linux account password too. */
static const char *SVC_PASSWORD = "Early-Exit-Oops!7";

/* Left in from a pre-audit debug build -- never referenced by any real
 * logic, but still linked into .rodata, so `strings` on the binary
 * finds it with zero reversing required. Confirms the scheme and the
 * attack in the engineers' own words. The flag substring is exactly 15
 * bytes ("HLC{" + 10 hex chars + "}"), same binary-patch trick as every
 * other Ironveil daemon: entrypoint.sh patches it in place once
 * CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG =
    "scheme=hmac-sha256 trunc=8 compare=naive-early-exit-memcmp "
    "NOT-CRYPTO_memcmp delay=simulated-embedded-per-byte "
    "attack=timing-byte-at-a-time-signature-forge HLC{XXXXXXXXXX}";

/* Privileged command names, compared with plain strcmp() -- also
 * visible to `strings`/objdump with zero dynamic analysis required. */
static const char *CMD_SELFTEST = "SENTINEL-SELFTEST";
static const char *CMD_DUMPCRED = "DUMP-CRED";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-veteran-sentinel";
static time_t START_TIME;
static unsigned char SENTINEL_KEY[KEY_LEN];

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

/* Computes the real (never disclosed in full) SIG_LEN-byte Sentinel
 * signature for an arbitrary attacker-chosen message, under the
 * randomly-generated SENTINEL_KEY. */
static void sentinel_sign(const char *message, unsigned char *out /* SIG_LEN */) {
    unsigned char *digest;
    unsigned int len;
    digest = HMAC(EVP_sha256(), SENTINEL_KEY, KEY_LEN,
                  (const unsigned char *)message, strlen(message), NULL, &len);
    memcpy(out, digest, SIG_LEN);
}

/*
 * THE VULNERABILITY. Naive, early-exit, byte-by-byte comparison of a
 * submitted signature against the real one -- functionally identical
 * to what memcmp()/strcmp() do, and to what a hand-written "==" loop
 * does in any language. This is exactly the kind of comparison code
 * that looks completely correct in review (it does correctly reject
 * every wrong signature) and is still a real, exploitable timing
 * side-channel, because WHEN it rejects depends on how many leading
 * bytes were right.
 *
 * The fix real systems use is a constant-time compare (OpenSSL's
 * CRYPTO_memcmp(), Python's hmac.compare_digest(), etc.) that always
 * inspects every byte and never branches on a per-byte basis. This
 * function deliberately does NOT do that.
 */
static int verify_signature(const unsigned char *submitted,
                             const unsigned char *real, size_t len) {
    struct timespec delay = {0, SENTINEL_BYTE_DELAY_NS};
    for (size_t i = 0; i < len; i++) {
        nanosleep(&delay, NULL);           /* simulated embedded per-byte cost */
        if (submitted[i] != real[i]) {
            return 0;                       /* <-- early exit: THE bug */
        }
    }
    return 1;
}

static int hex_decode(const char *hex, unsigned char *out, size_t outlen) {
    if (strlen(hex) != outlen * 2) return -1;
    for (size_t i = 0; i < outlen; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (unsigned char)byte;
    }
    return 0;
}

static void handle_client(int fd) {
    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL SENTINEL v1 ===\n"
        "Secure-comms command relay for field radio units. Authorized staff only.\n"
        "Every privileged command must carry a valid Sentinel signature\n"
        "(HMAC-SHA256 over the command, truncated, hex-encoded).\n"
        "First external audit in progress -- in-house crypto, not yet reviewed.\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, EXEC <message> <sig_hex>\n",
        f1);
    send_line(fd, banner);

    char buf[256];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[2048];
        char cmd[32] = {0}, msg[64] = {0}, sighex[64] = {0};
        sscanf(buf, "%31s %63s %63s", cmd, msg, sighex);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                      -- service health + uptime\n"
                "EXEC <message> <sig_hex>    -- run a signed command. sig_hex is a\n"
                "                               %d-byte (hex-encoded) Sentinel signature\n"
                "                               over <message>, verified against the\n"
                "                               real signing key.\n", SIG_LEN);
        } else if (strcmp(cmd, "STATUS") == 0) {
            char f3[64];
            hlc_flag(3, f3, sizeof(f3));
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\nFlag: %s\n", uptime, f3);
        } else if (strcmp(cmd, "EXEC") == 0) {
            if (msg[0] == '\0' || sighex[0] == '\0') {
                snprintf(reply, sizeof(reply), "ERR USAGE: EXEC <message> <sig_hex>\n");
            } else {
                unsigned char submitted[SIG_LEN];
                if (hex_decode(sighex, submitted, SIG_LEN) != 0) {
                    snprintf(reply, sizeof(reply),
                        "ERR BAD SIGNATURE FORMAT (need %d hex chars)\n", SIG_HEX_LEN);
                } else {
                    unsigned char real_sig[SIG_LEN];
                    sentinel_sign(msg, real_sig);
                    if (!verify_signature(submitted, real_sig, SIG_LEN)) {
                        snprintf(reply, sizeof(reply), "ERR INVALID SIGNATURE\n");
                    } else if (strcmp(msg, CMD_SELFTEST) == 0) {
                        char f4[64];
                        hlc_flag(4, f4, sizeof(f4));
                        snprintf(reply, sizeof(reply),
                            "OK SENTINEL-SELFTEST: signature forged correctly, no key leaked.\n"
                            "Flag: %s\n", f4);
                    } else if (strcmp(msg, CMD_DUMPCRED) == 0) {
                        char f5[64];
                        hlc_flag(5, f5, sizeof(f5));
                        snprintf(reply, sizeof(reply),
                            "OK DUMP-CRED: field-ops console credential follows.\n"
                            "user: svc_sentinel\n"
                            "pass: %s\n"
                            "Flag: %s\n", SVC_PASSWORD, f5);
                    } else {
                        snprintf(reply, sizeof(reply),
                            "OK: signature valid, but no handler registered for this command.\n");
                    }
                }
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    if (RAND_bytes(SENTINEL_KEY, KEY_LEN) != 1) {
        fprintf(stderr, "failed to generate Sentinel signing key\n");
        return 1;
    }

    START_TIME = time(NULL);

    fprintf(stderr, "[*] Sentinel signing key generated (%d bytes, never written to disk).\n", KEY_LEN);
    fprintf(stderr, "[*] Per-byte verification delay: %ld ns (simulated embedded radio unit).\n",
            (long)SENTINEL_BYTE_DELAY_NS);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "sentineld listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
