# Case File 7: Sentinel

*"Broadcasting the same command to three recipients under a shared low
exponent is not a hardness assumption. It's a format string for anyone
who passed an undergraduate crypto course."* That was Wren's closing
line on Broadcast. Sentinel is the case where, for once, nobody can
say the math itself was wrong.

Sentinel is the command-authentication layer sitting in front of every
Ironveil field-radio unit's privileged operations -- firmware pushes,
remote diagnostics, the works. Before a unit will act on a command, it
checks a signature over that command: HMAC-SHA256, keyed with a value
the unit itself never discloses. Wren pulled the design doc expecting
to find the usual home-rolled substitute for HMAC. It wasn't there.
HMAC-SHA256 is exactly the primitive the crypto team should have
reached for, used exactly the way the textbooks say to use it, over
exactly the thing it should be protecting. For the first time in this
audit, the *algorithm* passed clean.

So Wren did what the brief actually asks for on every case: stopped
reading the spec and started reading the disassembly. And there it
was, three functions below where the HMAC gets computed, in a routine
that doesn't even touch cryptography: the comparison between the
signature a caller sent and the real one the unit just computed.
Written the way almost everyone writes a byte comparison the first
time they ever write one -- a loop that checks each byte in turn and
returns the moment it finds one that doesn't match.

That is not a bug in HMAC-SHA256. HMAC-SHA256 doesn't know the
comparison exists. It's a bug in the five lines of C sitting next to
it, and it is just as serious as a broken cipher, because of what an
early-exit comparison hands anyone who can measure time: a correct
leading byte makes the loop run one iteration further than an
incorrect one does, before it gives up. One extra iteration costs
more wall-clock time. Measure carefully enough, across enough samples
to beat scheduling noise, and that becomes a question-and-answer
protocol with the unit: *is the first byte 0x00? 0x01? ... 0xFF?*,
repeated for every byte of the signature, in order. Not a brute force
across the whole signature at once -- a brute force across *one byte*,
256 times, over and over, each answer narrowing the next question.

Nobody has to factor anything. Nobody has to guess the key, or even
narrow it down -- the key is never touched, never approximated, never
needed. The entire signing secret stays exactly as secret as it was
before the attack started. What leaks is a single *valid signature*
for whatever message the attacker chose to ask about, forged one byte
at a time out of pure timing, for a message the unit was never shown
before and will now accept as authentic.

This is not exotic. Wren's note cites the fix by name because it's
been the standard answer for two decades: a constant-time comparison --
`CRYPTO_memcmp`, `hmac.compare_digest`, whatever a given language
calls its version -- inspects every byte regardless of where the first
mismatch is, so the response time carries no information about how
close a wrong guess was. It is a few lines of code. It was not here.

Wren's note this time is the shortest yet: *You didn't get the
primitive wrong. You got the five lines standing next to it wrong, and
those five lines are where this one actually lived.*
