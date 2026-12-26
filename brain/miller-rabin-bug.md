# Miller-Rabin Implementation Bug

## Issue

The `miller-rabin` proc in `Crypto::RSA` has an inner loop that returns
"composite" after a single squaring step fails to produce `-1 (mod n)`.
In a correct Miller-Rabin, the loop should continue squaring up to `r-1`
times and only conclude "composite" if **none** of them produce `-1`.

## Impact

Primes where `(p-1)` is divisible by 8 or higher powers of 2 (r >= 3)
may be falsely identified as composite. Examples from the 100-300 range
used by `rsa-keygen`: 113, 137, 193, 233, 241, 257, 281.

## Why it mostly works anyway

- For primes with r <= 2, the bug cannot trigger (the first squaring is
  always sufficient to find `-1` by group theory).
- `rsa-keygen` retries when `isprime` says "composite", so it still finds
  primes — just skips the r >= 3 ones, reducing the candidate pool.
- All primes in `primes.txt` (30011+) with r <= 2 are correctly identified.

## Second pre-existing issue

`tclsh swish.tcl` fails because `rsa-encrypt-decrypt-test` does `cd ..`
before opening `./inputmessage.txt`, which only works if run from a
subdirectory of the project root.
