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

## Remaining code quality issues

- **`variable` used as locals in `miller-rabin`**: `variable basecounter`,
  `variable d`, `variable r`, `variable x` create namespace-level state
  instead of proc-local variables. Should be plain `set` for locals.
  Same issue in `isperfectsquare` with `variable square`.

- **`test-primes` uses fragile relative path**: `open {./primes.txt}` has
  the same fragility that was fixed for `inputmessage.txt`. Should use
  `file dirname [file normalize [info script]]` pattern.

- **`rsa-keygen` asymmetric error handling**: Coprimality of `e` with `p-1`
  retries in a loop, but the `q-1` check just prints an error and returns
  with no keys. Consider retrying or returning an error code.
