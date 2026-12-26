# rsa-tcl

A pure-Tcl library implementing RSA cryptography with Miller-Rabin primality testing.

**Author:** Reese Krome

## Overview

rsa-tcl provides a pure-Tcl implementation of RSA key generation, encryption, and decryption. It includes a Miller-Rabin primality test (loosely based on the Baillie–PSW approach) and supporting number-theory utilities such as GCD, extended GCD, modular inverse, and LCM.

Key generation follows the method described by Burt Kaliski at RSA Labs ([reference PDF](http://www.mathaware.org/mam/06/Kaliski.pdf)).

> **Note:** This is an educational implementation. It uses small key sizes (primes in the 100–300 range) and Tcl's built-in integer arithmetic, which makes it unsuitable for production cryptography.

## Quick Start

```tcl
source rsa.tcl

# Generate an RSA keypair
Crypto::RSA::rsa-keygen

# Retrieve the keys (each is a list: {exponent modulus})
set pub [Crypto::RSA::getpubkey]   ;# {e n}
set prv [Crypto::RSA::getprvkey]   ;# {d n}

# Encrypt a single character code (m^e mod n)
set m 72  ;# ASCII for 'H'
set c [expr {$m ** [lindex $pub 0] % [lindex $pub 1]}]

# Decrypt (c^d mod n)
set plain [expr {$c ** [lindex $prv 0] % [lindex $prv 1]}]
# plain == 72
```

## API Reference

The library is organized into two namespaces: `Crypto::RSA` for RSA-specific operations and `Crypto` for general math utilities.

### Namespace `Crypto::RSA`

#### Key Management

| Proc | Arguments | Returns | Description |
|------|-----------|---------|-------------|
| `getpubkey` | — | `{e n}` | Returns the current public key as a two-element list. |
| `getprvkey` | — | `{d n}` | Returns the current private key as a two-element list. |
| `rsa-keygen` | — | — | Generates an RSA keypair and stores it in the namespace variables `pubkey` and `prvkey`. |

##### `rsa-keygen` Details

Generates RSA keys by:

1. Selecting two random primes `p` and `q` in the range [100, 300].
2. Computing `n = p * q`.
3. Choosing a random public exponent `e` in [3, n-1] that is coprime to both `(p-1)` and `(q-1)`.
4. Computing `L = lcm(p-1, q-1)`.
5. Computing private exponent `d` as the modular inverse of `e mod L`.
6. Storing `{e n}` as `pubkey` and `{d n}` as `prvkey`.

If `e` cannot be found coprime to `(q-1)`, the proc prints an error message and returns without setting keys.

#### Primality Testing

| Proc | Arguments | Returns | Description |
|------|-----------|---------|-------------|
| `setprime` | `prime` | — | Sets the internal `num` variable used by the primality procs. |
| `isprime` | `value` | `"composite"` or `"num is probably prime"` | Tests whether `value` is prime using trial division followed by Miller-Rabin. |
| `miller-rabin` | `max witnesscounter` | `"composite"` or `"num is probably prime"` | Runs the Miller-Rabin test on the current `num`. `max` controls how many base-2 factors to search for; `witnesscounter` controls how many random witnesses to test. |
| `trialdivision` | `max` | `1` (divisible) or `0` (no small factors) | Checks whether `num` is divisible by any integer in [2, max). |

##### `isprime` Details

A simplified Baillie–PSW-style test (without the Lucas pseudoprime step):

1. Trial division up to 99 — returns `"composite"` immediately if a small factor is found.
2. If no small factors, runs `miller-rabin 4 10` (search up to 4 base-2 factors, test 10 witnesses).

#### Built-in Tests

| Proc | Arguments | Returns | Description |
|------|-----------|---------|-------------|
| `test-primes` | — | — | Reads `primes.txt` and tests each number for primality. Prints results to stdout. |
| `rsa-encrypt-decrypt-test` | — | — | Generates keys, encrypts `inputmessage.txt` character-by-character, decrypts, and prints each stage to stdout. |

### Namespace `Crypto`

General-purpose math utilities used by the RSA implementation.

| Proc | Arguments | Returns | Description |
|------|-----------|---------|-------------|
| `isperfectsquare` | `testnumber` | `1` (yes) or `0` (no) | Checks whether a number is a perfect square using floating-point sqrt. |
| `gcd` | `p q` | integer | Computes the greatest common divisor using the Euclidean algorithm. Always returns a positive value. |
| `gcdExt` | `a b` | `{s t g}` | Extended Euclidean algorithm. Returns Bézout coefficients `s`, `t` and gcd `g` such that `a*s + b*t = g`. |
| `modInv` | `a m` | integer | Computes the modular inverse of `a mod m`. Throws an error if no inverse exists (i.e., `gcd(a, m) ≠ 1`). |
| `lcm` | `p q` | integer | Computes the least common multiple. Returns 0 if either argument is 0. |
| `randrange` | `min max` | integer | Returns a random integer in [min, max]. Uses Tcl's `rand()`. |

## Data Files

Test fixture data lives in `tests/fixtures/`:

| File | Description |
|------|-------------|
| `tests/fixtures/primes.txt` | Tab-separated list of known primes, used by `test-primes` for validation. |
| `tests/fixtures/sample-message.txt` | Sample plaintext message used by `rsa-encrypt-decrypt-test`. |
| `tests/fixtures/composites.txt` | Space-separated list of composite numbers (for testing). |

## Project Structure

```
rsa-tcl/
├── rsa.tcl                # Main library — Crypto and Crypto::RSA namespaces
├── tests/
│   ├── all.tcl            # Test runner
│   ├── rsa.test           # RSA and math utility tests
│   └── fixtures/
│       ├── primes.txt     # Known primes for testing
│       ├── composites.txt # Composite numbers for testing
│       └── sample-message.txt  # Sample plaintext for encrypt/decrypt test
├── todos.md               # Project backlog
└── brain/                 # Persistent memory (Obsidian vault)
```

## Running

```bash
# Use interactively
tclsh
% source rsa.tcl
% Crypto::RSA::isprime 104729
num is probably prime

# Run the built-in encrypt/decrypt demo
tclsh
% source rsa.tcl
% Crypto::RSA::rsa-encrypt-decrypt-test
```

## Limitations

- **Small key sizes** — Primes are selected from [100, 300], producing moduli around 10,000–90,000. Real RSA uses 2048+ bit keys.
- **No padding** — Encryption is raw textbook RSA (m^e mod n) with no OAEP or PKCS#1 padding.
- **Character-by-character** — Each ASCII character is encrypted independently, making it vulnerable to frequency analysis.
- **Non-deterministic keygen** — `rsa-keygen` retries if the randomly chosen `e` is not coprime to `(p-1)` or `(q-1)`, up to a configurable limit.
- **Floating-point sqrt** — `isperfectsquare` uses floating-point arithmetic, which may be inaccurate for very large numbers.
