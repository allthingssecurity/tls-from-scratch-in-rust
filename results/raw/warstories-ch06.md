# War stories, chapter 6

## One correction is not enough (2026-12-09)

veil's long division guesses each quotient limb from the top two limbs of the remainder and the top limb of the
divisor, after scaling the divisor so its top bit is set. Knuth (TAOCP vol. 2, 4.3.1, Theorem B) and HAC Note 14.23
say the guess is then at most 2 too big, so `divrem` lowers it in a `while` loop. To see whether the second
correction ever happens, the loop was changed to an `if` (one correction at most) and the referee rerun:

    10003 cases, 9697 equal, 306 differ

306 wrong answers in 10,003 cases (divrem and powmod): rare per quotient limb, common over a whole computation. With
the `while` restored, all 10,003 agree with Python. The referee's awkward inputs (runs of ff limbs, 2^63 limbs) make
the second correction more likely than random numbers alone would.

## openssl reads only its own key files

To make openssl compute with the chapter's fixed private keys, run.sh writes each private number in the PKCS #8 file
format openssl reads, with `openssl asn1parse -genconf` (algorithm dhKeyAgreement, the RFC 7919 prime, g = 2).
openssl 3.6.2 recognised the parameters as the named group (`GROUP: ffdhe2048` in `pkey -text`) and computed the
public key from the private one itself, which gave a second, independent check of `veil dh public`.
