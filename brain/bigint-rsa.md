# Big-Integer RSA Support

## What was done (commit 64b583f)

Expanded RSA key sizes from ~8-bit primes (range [100, 300]) to configurable
arbitrary-precision primes using Tcl 8.5's native bigint support. Default is
512-bit primes (~1024-bit modulus).

## Key learnings

### Tcl 8.5 bigint performance
- `expr` handles arbitrary-precision integers transparently, including
  bitwise ops (`&`, `|`, `<<`, `>>`).
- modpow on 512-bit numbers: ~1.4ms per call.
- Finding a 512-bit prime: ~70ms (testing ~100 candidates).
- Full 512-bit keygen + encrypt/decrypt demo: ~1-2 seconds.

### rand() precision limit
- `rand()` returns a double with ~53 bits of precision.
- For 64+ bit random numbers, need to build up from multiple rand() calls.
- Used 30-bit chunks (safe within double precision) to build arbitrary-size
  random integers.
- Added `randbigint` and `randrange_big` to handle this.

### miller-rabin factoring was limited
- The old `max` parameter (set to 4) limited base-2 factoring of n-1 to
  at most r=3. For large primes where (p-1) has higher powers of 2, this
  produced incomplete factoring, potentially giving wrong results.
- Replaced with a simple while-divide-by-2 loop for complete factoring.

### binary format c* overflow
- With large keys, ciphertext values are 512+ bit numbers. `binary format c*`
  expects byte-sized values and throws "integer value too large to represent."
- Wrapped in `catch` to gracefully degrade the display.

## Pre-existing issues NOT fixed (out of scope)

- `trialdivision` self-divides for primes < max (e.g., trialdivision 99
  misclassifies prime 97 as composite). Only affects primes < 99; irrelevant
  for the default 512-bit keygen but would bite if someone passes bitsize < 7.
- `test-primes` still uses fragile `./primes.txt` relative path.
- `variable` used for locals in `isperfectsquare` (noted in miller-rabin-bug.md).
