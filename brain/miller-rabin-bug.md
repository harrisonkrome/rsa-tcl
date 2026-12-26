# Miller-Rabin Implementation Bug (RESOLVED)

## Issue (fixed in commit 1270635)

The `miller-rabin` proc in `Crypto::RSA` had an inner loop that returned
"composite" after a single squaring step failed to produce `-1 (mod n)`.
In a correct Miller-Rabin, the loop should continue squaring up to `r-1`
times and only conclude "composite" if **none** of them produce `-1`.

**Fix**: The inner loop now uses a `found` flag, iterates `r-1` times,
and only returns "composite" after the loop if no squaring produced `n-1`.
Test `isprime-r3-primes` in `tests/rsa.test` covers primes with r >= 3
(113, 137, 193, 233, 241, 257, 281) that previously failed.

## cd side effect (fixed in commit 1270635)

`rsa-encrypt-decrypt-test` used `cd ..` before opening `./inputmessage.txt`,
which only worked if run from a subdirectory of the project root.

**Fix**: Replaced with `file dirname [file normalize [info script]]` to
locate `inputmessage.txt` relative to the script. Test `source-no-cd-side-effect`
in `tests/rsa.test` verifies sourcing doesn't change cwd.

## variable used as locals (fixed in commit 9901ce0)

`miller-rabin` used `variable basecounter`, `variable d`, `variable r`,
`variable x` — these create namespace-level state instead of proc-local
variables. Same issue in `isperfectsquare` with `variable square`.

**Fix**: Replaced all with plain `set` for correct proc-local scoping.

## rsa-keygen asymmetric error handling (fixed in commit eb67b78)

Coprimality of `e` with `p-1` retried in a loop, but the `q-1` check
just printed an error and returned with no keys.

**Fix**: Combined both coprimality checks into a single retry loop with
a 1000-attempt limit. On exhaustion, raises a proper Tcl error via
`return -code error` instead of silently returning empty keys. Tests
`rsa-keygen-coprime-both` and `rsa-keygen-multiple-seeds` verify keygen
succeeds across 50+ seeds.

## Remaining code quality issues

- **`test-primes` uses fragile relative path**: `open {./primes.txt}` has
  the same fragility that was fixed for `inputmessage.txt`. Should use
  `file dirname [file normalize [info script]]` pattern.
