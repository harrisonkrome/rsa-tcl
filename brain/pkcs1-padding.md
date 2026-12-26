# PKCS#1 v1.5 Padding Implementation

## What was added

New procs in `Crypto::RSA` namespace implementing PKCS#1 v1.5 encryption
padding per RFC 8017, Section 7.2:

- `pkcs1v15-pad` / `pkcs1v15-unpad` — core padding/unpadding logic
- `rsa-encrypt-pkcs1` / `rsa-decrypt-pkcs1` — full encrypt/decrypt with padding
- `byte-length`, `bytes-to-int`, `int-to-bytes` — byte/integer helpers
- `Crypto::modpow` — efficient modular exponentiation (repeated squaring)

The original `rsa-encrypt-decrypt-test` demo is unchanged.

## Key size limitation

PKCS#1 v1.5 padding adds 11 bytes of overhead (0x00 + 0x02 + 8 PS + 0x00),
so the modulus must be at least 11 bytes for an empty message, or 11+mLen
bytes for a message of mLen bytes.

Current keygen uses primes in [100,300], giving modulus n of approximately
10,000–90,000 (2–3 bytes). This is **far too small** for PKCS#1 v1.5.

To use `rsa-encrypt-pkcs1` / `rsa-decrypt-pkcs1`, the keygen must be
updated to produce primes large enough that n has at least 11 bytes
(~88 bits), requiring primes of roughly 44+ bits each.

## Test approach

Tests in `tests/pkcs1.test` use Mersenne primes M31 (2^31-1) and M61
(2^61-1) to construct a ~92-bit modulus with known keys, verifying the
full encrypt/decrypt round-trip including padding.

A dedicated test (`pkcs1-current-keysize-too-small`) documents that the
current keygen's modulus is insufficient for PKCS#1 v1.5.
