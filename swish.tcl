namespace eval Crypto {
    # functions that implement useful mathematical algorithms used in cryptography
    # Auth: Reese Krome

    namespace eval RSA {
        # functions that implement RSA math and primality tests
        # simple encryption and decryption with non-standard key formats

        # num is a randomly selected number that will be checked for primality
        variable num 0
        variable pubkey {}
        variable prvkey {}

        proc getpubkey {} {
            variable pubkey
            return $pubkey
        }
        proc getprvkey {} {
            variable prvkey
            return $prvkey
        }
        proc setprime {prime} {
            # set the global prime variable
            variable num
            set num $prime
        }
        proc miller-rabin {witnesscounter} {
            # An implementation of the Miller-Rabin primality test
            #    witnesscounter: the number of witness rounds to perform
            #
            # Properly factors n-1 as d * 2^r (d odd) and uses modular
            # exponentiation so it works with arbitrary-precision primes.

            variable num

            set n_minus_1 [expr {$num - 1}]

            # Factor n-1 as d * 2^r where d is odd
            set d $n_minus_1
            set r 0
            while {$d % 2 == 0} {
                set d [expr {$d / 2}]
                incr r
            }

            if {$r == 0} {
                # n-1 is odd means n is even; composite (n > 2 handled by caller)
                return {composite}
            }

            for {set k 0} {$k < $witnesscounter} {incr k} {
                set a [Crypto::randrange_big 2 [expr {$num - 2}]]
                set x [Crypto::modpow $a $d $num]
                if {$x == 1 || $x == $n_minus_1} {
                    continue
                }

                # Square x up to r-1 times; if any squaring yields n-1,
                # this witness is inconclusive (continue to next witness).
                set found 0
                for {set index 0} {$index < [expr {$r - 1}]} {incr index} {
                    set x [expr {($x * $x) % $num}]
                    if {$x == $n_minus_1} {
                        set found 1
                        break
                    }
                }
                if {!$found} {
                    # None of the squarings produced n-1, so 'a' is a
                    # witness for the compositeness of num.
                    return {composite}
                }
            }
            return {num is probably prime}

        }
        proc trialdivision {max} {
            # check if the number has small prime factors
            # returns 1 if the number is divisible by small numbers
            variable num

            for {set idx 2} {$idx < $max} {incr idx} {
                if {[expr {$num % $idx == 0}]} {
                    return 1;
                }
            }
            return 0;
        }
        proc isprime {value} {
            # Based on the Baillie–PSW primality test
            # Lucas pseudoprimes have not been implemented but this does an OK job

            variable num
            set num $value

            # Try trial division up to 99 for efficiency. If no small factors are found, do a primality test
            if {[trialdivision 99]} {
                return {composite}
            } else {
                return [miller-rabin 10]
            }
        }
        proc test-primes {} {
            # tests each number in the list and tests primality
            # requires a file with a space separated list of primes

            set scriptdir [file dirname [file normalize [info script]]]
            set primes [gets [open [file join $scriptdir tests fixtures primes.txt]]]
            foreach prime $primes {
                puts [isprime $prime]
            }
        }
        proc rsa-encrypt-decrypt-test {} {
            # generate keys
            rsa-keygen
            variable pubkey
            variable prvkey
            puts $pubkey
            puts $prvkey

            # set the input data
            set scriptdir [file dirname [file normalize [info script]]]
            set plaintext [gets [open [file join $scriptdir tests fixtures sample-message.txt]]]
            puts "input data: $plaintext"

            set strlen [string length $plaintext]
            set plainnumeric {}
            set ciphertext {}
            set numericcipher {}
            set numericplain {}
            set outputmessage {}

            for {set index 0} {$index < $strlen} {incr index} {
                lappend plainnumeric [scan [string index $plaintext $index] %c ]
            }
            puts "numeric input data: $plainnumeric"

            foreach element $plainnumeric {
                # m^e mod n
                lappend numericcipher [Crypto::modpow $element [lindex $pubkey 0] [lindex $pubkey 1]]
            }
            puts "numeric cipher data: $numericcipher"

            for {set index 0} {$index < $strlen} {incr index} {
                if {[catch {binary format c* [lindex $numericcipher $index]} formatted]} {
                    set formatted "*"
                }
                lappend ciphertext $formatted
            }
            set joinedtext [join $ciphertext ""]
            puts "cipher text: $joinedtext"

            foreach element $numericcipher {
                # c^d mod n
                lappend numericplain [Crypto::modpow $element [lindex $prvkey 0] [lindex $prvkey 1]]
            }
            puts "decrypted numeric data: $numericplain"

            for {set index 0} {$index < $strlen} {incr index} {
                lappend outputmessage [binary format c* [lindex $numericplain $index]]
            }
            set joinedtext [join $outputmessage ""]
            puts "plain text: $joinedtext"
        }
        proc rsa-keygen {{bitsize 512}} {
            # computes RSA keys as per Burt Kaliski at RSA Labs
            # http://www.mathaware.org/mam/06/Kaliski.pdf
            # bitsize: approximate bit length of each prime p and q

            # selects large primes p and q of the given bit size
            # computes n as pq
            # computes e to be coprime with L = lcm(p-1, q-1)
            # computes d to be the modular inverse of e mod L
            # sets the pubkey variable to be e, n
            # sets the prvkey variable to be d, n

            # Generate prime p: start with a random odd number, increment by 2 until prime
            set prand [Crypto::randbigint $bitsize]
            set prand [expr {$prand | 1}]
            while {[isprime $prand] eq {composite}} {
                set prand [expr {$prand + 2}]
            }

            # Generate prime q (distinct from p)
            set qrand [Crypto::randbigint $bitsize]
            set qrand [expr {$qrand | 1}]
            while {[isprime $qrand] eq {composite} || $qrand == $prand} {
                set qrand [expr {$qrand + 2}]
            }

            set n [expr {$prand * $qrand}]

            # compute L to be the least common multiple of p-1, q-1
            # de ≡ 1 ( mod L )
            set L [Crypto::lcm [expr {$prand - 1}] [expr {$qrand - 1}]]

            # select public exponent e coprime with L
            set e [Crypto::randrange_big 3 [expr {$n - 1}]]
            while {[Crypto::gcd $e $L] != 1} {
                set e [Crypto::randrange_big 3 [expr {$n - 1}]]
            }

            puts "p: $prand q: $qrand n: $n e: $e L: $L"

            # compute d to be the modular inverse of e mod L
            set d [Crypto::modInv $e $L]

            # e*d mod L should be 1

            variable pubkey
            variable prvkey
            set pubkey "$e $n"
            set prvkey "$d $n"

        }
        proc byte-length {n} {
            # Return the number of bytes needed to represent integer n
            if {$n <= 0} {return 1}
            set k 0
            while {$n > 0} {
                set n [expr {$n / 256}]
                incr k
            }
            return $k
        }
        proc bytes-to-int {bytes} {
            # Convert a list of byte values (0-255) to a big integer (big-endian)
            set result 0
            foreach b $bytes {
                set result [expr {$result * 256 + $b}]
            }
            return $result
        }
        proc int-to-bytes {num k} {
            # Convert a non-negative integer to a list of exactly k bytes (big-endian)
            set bytes {}
            for {set i 0} {$i < $k} {incr i} {
                set bytes [linsert $bytes 0 [expr {$num % 256}]]
                set num [expr {$num / 256}]
            }
            return $bytes
        }
        proc pkcs1v15-pad {messageBytes k} {
            # PKCS#1 v1.5 encryption padding (RFC 8017, Section 7.2.1)
            # Format: 0x00 || 0x02 || PS || 0x00 || M
            # PS: at least 8 random non-zero bytes
            # k: byte length of modulus n
            set mLen [llength $messageBytes]
            if {$mLen > $k - 11} {
                return -code error "message too long for PKCS#1 v1.5 padding (mLen=$mLen, k=$k, max=[expr {$k - 11}])"
            }
            set psLen [expr {$k - $mLen - 3}]
            set padded [list 0 2]
            for {set i 0} {$i < $psLen} {incr i} {
                lappend padded [Crypto::randrange 1 255]
            }
            lappend padded 0
            foreach b $messageBytes {
                lappend padded $b
            }
            return $padded
        }
        proc pkcs1v15-unpad {paddedBytes} {
            # PKCS#1 v1.5 decryption unpadding (RFC 8017, Section 7.2.2)
            # Expects: 0x00 || 0x02 || PS || 0x00 || M
            # PS must be at least 8 non-zero bytes
            set k [llength $paddedBytes]
            if {$k < 11} {
                return -code error "PKCS#1 v1.5: padded block too short"
            }
            if {[lindex $paddedBytes 0] != 0} {
                return -code error "PKCS#1 v1.5: first byte is not 0x00"
            }
            if {[lindex $paddedBytes 1] != 2} {
                return -code error "PKCS#1 v1.5: second byte is not 0x02"
            }
            # Find the 0x00 separator after PS
            set sepIdx -1
            for {set i 2} {$i < $k} {incr i} {
                if {[lindex $paddedBytes $i] == 0} {
                    set sepIdx $i
                    break
                }
            }
            if {$sepIdx == -1} {
                return -code error "PKCS#1 v1.5: no 0x00 separator found"
            }
            # PS must be at least 8 bytes (indices 2 through sepIdx-1)
            set psLen [expr {$sepIdx - 2}]
            if {$psLen < 8} {
                return -code error "PKCS#1 v1.5: padding string too short ($psLen bytes, minimum 8)"
            }
            # Extract message bytes after the separator
            set messageBytes {}
            for {set i [expr {$sepIdx + 1}]} {$i < $k} {incr i} {
                lappend messageBytes [lindex $paddedBytes $i]
            }
            return $messageBytes
        }
        proc rsa-encrypt-pkcs1 {message pubkey} {
            # RSA encryption with PKCS#1 v1.5 padding
            # message: plaintext string to encrypt
            # pubkey: list of {e n}
            # Returns: ciphertext as a big integer
            # NOTE: Requires byte-length(n) >= 11 + message length.
            #       Current keygen (primes 100-300) produces keys too small.
            set e [lindex $pubkey 0]
            set n [lindex $pubkey 1]
            set k [byte-length $n]
            # Convert message string to byte values
            set messageBytes {}
            set len [string length $message]
            for {set i 0} {$i < $len} {incr i} {
                lappend messageBytes [scan [string index $message $i] %c]
            }
            # Apply PKCS#1 v1.5 padding
            set padded [pkcs1v15-pad $messageBytes $k]
            # Convert padded block to integer
            set m [bytes-to-int $padded]
            if {$m >= $n} {
                return -code error "padded message integer >= modulus n"
            }
            # Encrypt: c = m^e mod n
            return [Crypto::modpow $m $e $n]
        }
        proc rsa-decrypt-pkcs1 {ciphertext prvkey} {
            # RSA decryption with PKCS#1 v1.5 unpadding
            # ciphertext: big integer (encrypted message)
            # prvkey: list of {d n}
            # Returns: plaintext string
            set d [lindex $prvkey 0]
            set n [lindex $prvkey 1]
            set k [byte-length $n]
            # Decrypt: m = c^d mod n
            set m [Crypto::modpow $ciphertext $d $n]
            # Convert to k-byte block
            set paddedBytes [int-to-bytes $m $k]
            # Validate and strip PKCS#1 v1.5 padding
            set messageBytes [pkcs1v15-unpad $paddedBytes]
            # Convert byte values to string
            set message ""
            foreach b $messageBytes {
                append message [format %c $b]
            }
            return $message
        }
    }

    proc isperfectsquare {testnumber} {
        # check if a number is a perfect square
        set square [::tcl::mathfunc::sqrt $testnumber]
        return [expr {abs($square - int($square)) > 0 ? 0 : 1}]
    }
    proc gcd {p q} {
        while 1 {
            if {![set p [expr {$p % $q}]]} {return [expr { $q>0 ? $q : -$q }]}
            if {![set q [expr {$q % $p}]]} {return [expr { $p>0 ? $p : -$p }]}
        }
    }
    proc gcdExt {a b} {
        if {$b == 0} {
            return [list 1 0 $a]
        }
        set q [expr {$a / $b}]
        set r [expr {$a % $b}]
        lassign [gcdExt $b $r] s t g
        return [list $t [expr {$s - $q*$t}] $g]
    }
    proc modInv {a m} {
        lassign [gcdExt $a $m] i -> g
        if {$g != 1} {
            return -code error "no inverse exists of $a %! $m"
        }
        while {$i < 0} {
            incr i $m
        }
        return $i
    }
    proc lcm {p q} {
        set m [expr {$p * $q}]
        if {!$m} {return 0}
        while 1 {
            set p [expr {$p % $q}]
            if {!$p} { return [expr {$m / $q}] }
            set q [expr {$q % $p}]
            if {!$q} { return [expr {$m / $p}] }
        }
    }
    proc randrange {min max} {
        # get a random number within a range
        return [expr {int(rand()*($max - $min + 1)) + $min}]
    }
    proc modpow {base exp mod} {
        # Binary modular exponentiation: base^exp mod mod
        # Required for RSA with large keys where direct expr {a ** e % n}
        # would create astronomically large intermediates.
        set result 1
        set base [expr {$base % $mod}]
        while {$exp > 0} {
            if {$exp & 1} {
                set result [expr {($result * $base) % $mod}]
            }
            set exp [expr {$exp >> 1}]
            set base [expr {($base * $base) % $mod}]
        }
        return $result
    }
    proc randbigint {bits} {
        # Generate a random integer with exactly 'bits' bits (top bit set).
        # Uses multiple rand() calls (each ~30 bits of entropy) to build
        # up an arbitrary-precision integer.
        if {$bits <= 0} { return 0 }
        set result 0
        set remaining $bits
        while {$remaining > 0} {
            set chunk [expr {$remaining > 30 ? 30 : $remaining}]
            set val [expr {int(rand() * (1 << $chunk))}]
            set result [expr {($result << $chunk) | $val}]
            set remaining [expr {$remaining - $chunk}]
        }
        # Set the top bit to ensure exactly 'bits' bits
        set result [expr {$result | (1 << ($bits - 1))}]
        # Clear any bits above 'bits'
        set result [expr {$result & ((1 << $bits) - 1)}]
        return $result
    }
    proc randrange_big {min max} {
        # Random integer in [min, max] for arbitrary-sized ranges.
        # Uses randbigint with extra bits to minimize modular bias.
        set range [expr {$max - $min + 1}]
        if {$range <= 0} { return $min }
        # Calculate bits needed to represent range
        set bits 0
        set tmp $range
        while {$tmp > 0} {
            set tmp [expr {$tmp >> 1}]
            incr bits
        }
        # Generate with 64 extra bits to make bias negligible
        set raw [randbigint [expr {$bits + 64}]]
        return [expr {($raw % $range) + $min}]
    }
}


Crypto::RSA::rsa-encrypt-decrypt-test
