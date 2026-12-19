# encutil — password-based encryption utility (C / OpenSSL 3, Linux + Windows)

One source file builds on Ubuntu 24.04 and Windows 10/11. Files encrypted on
one OS decrypt on the other: the format and key derivation are identical.

## Building on Linux (Ubuntu 24.04)

```
sudo apt install build-essential libssl-dev
make            # builds ./encutil
make test       # full suite: 141 functional checks + 12 performance/memory checks
make test-quick # functional checks only (skips perf/valgrind, ~15 s)
make perf       # performance/memory section only
make test-large # opt-in: 1 GiB and 2.5 GiB round trips (needs ~6 GB RAM, ~8 GB disk)
./encutil bench # PBKDF2 timing table
```

The performance section uses these tools and skips any that are missing:
```
sudo apt install hyperfine valgrind linux-tools-common linux-tools-$(uname -r)
```
Ubuntu often blocks `perf` for normal users. If so, the script says so and
skips it; run `sudo sysctl kernel.perf_event_paranoid=1` (until reboot) or
`sudo make perf` to include it.

## Building on Windows 11

**Option A — MSYS2 (recommended; same Makefile and tests as Linux)**

1. Install MSYS2 from https://www.msys2.org and open the **"MSYS2 UCRT64"** shell.
2. Install the toolchain and OpenSSL:
   ```
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-openssl make diffutils
   ```
3. In the project folder:
   ```
   make            # builds encutil.exe
   make test       # same functional checks, including the Linux-made fixtures
                   # (the Linux-only perf section skips itself automatically)
   ```
   Run it from the UCRT64 shell (`./encutil ...`), or from PowerShell/cmd
   with `C:\msys64\ucrt64\bin` on your PATH so `libcrypto-3-x64.dll` is found.

**Option B — Visual Studio (MSVC)**

Install OpenSSL with vcpkg (`vcpkg install openssl:x64-windows`), then from an
"x64 Native Tools Command Prompt":
```
cl /O2 /W3 /std:c11 encutil.c /I<vcpkg>\installed\x64-windows\include ^
   /link /LIBPATH:<vcpkg>\installed\x64-windows\lib libcrypto.lib
```
The test script needs bash, so run it from Git Bash or MSYS2.

**Option C — WSL2:** `wsl --install -d Ubuntu-24.04`, then follow the Linux steps.

**Prebuilt `encutil.exe`:** a statically linked x64 build (no DLLs needed),
cross-compiled from Linux with `make windows OPENSSL_WIN=<mingw openssl>`.

### What's different on Windows (all behind `#ifdef _WIN32`)

| Area | Linux | Windows | Why it matters |
|---|---|---|---|
| Password prompt echo | `termios` | `SetConsoleMode` (clears `ENABLE_ECHO_INPUT`) | `<termios.h>` doesn't exist on Windows |
| stdin/stdout | binary by default | `_setmode(..., _O_BINARY)` at startup | Text mode turns `\n` into `\r\n` and stops reading at byte `0x1A`, which would corrupt ciphertext piped via `-in -` / `-out -` |
| Benchmark timer | `clock_gettime(CLOCK_MONOTONIC)` | `QueryPerformanceCounter` | MSVC has no `clock_gettime` |
| Password line ending | strips `\n` | strips `\r\n` | Binary-mode stdin keeps the CR from the Enter key |

Named files were already opened with `"rb"`/`"wb"`, so they behave the same everywhere.

### Git and line endings

`.gitattributes` marks `fixtures/*` as binary and keeps `*.sh` and the Makefile
LF-only. Without it, Git for Windows' default `autocrlf` would rewrite
`plaintext.txt` and `run_tests.sh` with CRLF on checkout, breaking the
known-answer tests and the bash script.

## Usage

```
encutil encrypt -in FILE | -text STR [-out FILE] [-c aes128|aes256|3des] [-m cbc|gcm]
                [-H sha256|sha512] [-i ITERATIONS] [-p PASSWORD]
encutil decrypt -in FILE [-out FILE|-] [-p PASSWORD] [-v]
encutil hash    -in FILE | -text STR [-H sha256|sha512]
encutil info    -in FILE
encutil bench
```

Defaults: `-c aes256 -m gcm -H sha256 -i 600000`. Output defaults to `FILE.enc`
(encrypt) / `FILE.dec` (decrypt); the input file is never overwritten. `-in -`
reads stdin, `-out -` writes stdout. If `-p` is omitted the password is prompted
with echo off (or taken from `$ENCUTIL_PASSWORD`). Binary and text inputs are
treated identically as byte strings.

## Key derivation

CBC-HMAC:
```
Km = PBKDF2-HMAC-<hash>(password, salt[16], iterations)        |Km| = hash length
Ke = PBKDF2-HMAC-<hash>(Km, "encutil-enc-key-v1", 1)           |Ke| = cipher key length
Kh = PBKDF2-HMAC-<hash>(Km, "encutil-mac-key-v1", 1)           |Kh| = hash length
```
GCM: `Ke = PBKDF2-HMAC-<hash>(password, salt, iterations)`, |Ke| = cipher key length.
GCM provides its own authentication, so no Kh is derived.

Encryption order (CBC-HMAC): derive keys → encrypt (PKCS#7) → HMAC over
`header ‖ salt ‖ IV ‖ ciphertext` (encrypt-then-MAC), written into the slot
between the salt and the IV. Decryption verifies the
HMAC with a constant-time compare (`CRYPTO_memcmp`) **before** initialising the
cipher; on failure nothing is decrypted and no output file is created. For GCM,
`header ‖ salt` is passed as AAD and OpenSSL withholds plaintext if the tag
fails (the buffer is wiped and discarded).

## Output file format (all integers big-endian)

```
metadata (header ‖ salt) | HMAC | IV | encrypted data
```
In GCM mode the 16-byte GCM tag sits in the HMAC position. `encutil info -in FILE`
prints the exact byte range of every field.

| offset | size | field | notes |
|---|---|---|---|
| 0 | 4 | magic | `"ENCU"` |
| 4 | 1 | version | 1 |
| 5 | 1 | cipher id | 1=AES-128, 2=AES-256, 3=3DES |
| 6 | 1 | mode id | 1=CBC-HMAC, 2=GCM |
| 7 | 1 | hash id | 1=SHA-256, 2=SHA-512 |
| 8 | 4 | iterations | |
| 12 | 1 | salt length | 16 |
| 13 | 1 | IV length | 16 (AES-CBC), 8 (3DES), 12 (GCM) |
| 14 | 1 | tag length | 32/64 (HMAC), 16 (GCM) |
| 15 | 1 | reserved | 0 |
| 16 | 8 | ciphertext length | |
| 24 | 16 | salt | random; last field of the metadata |
| 40 | tag len | HMAC (CBC-HMAC) or GCM tag | HMAC covers every other byte of the file |
| 40 + tag len | IV len | IV | random |
| … to end | ct len | encrypted data | |

Example, AES-256-CBC with HMAC-SHA256: header 0–23, salt 24–39, HMAC 40–71,
IV 72–87, ciphertext from 88.

---

## Answers to the design questions

### 1. How many iterations for Km?

**Default: 600,000.** Configurable with `-i` (floor 1,000; stored in the
header, so decryption always uses whatever was chosen).

Benchmark (`encutil bench`, OpenSSL 3.0.13, single core of the build machine):

```
iterations     SHA-256 (ms)   SHA-512 (ms)
10000                   4.0            7.4
100000                 28.3           73.0
210000                 60.0          153.6
300000                 86.8          223.5
600000                171.6          445.9   <- default
1000000               290.1          738.7
2000000               569.3         1483.9
```

Reasoning: the target for an interactive tool is roughly a quarter- to half-second
per key derivation — imperceptible to a user typing a password once, but a
multiplier of ~10⁵–10⁶ over a single hash for an attacker guessing offline.
600,000 lands at 0.17 s (SHA-256) / 0.45 s (SHA-512) here, and it matches
OWASP's current PBKDF2-HMAC-SHA256 recommendation, so it's defensible without
being arbitrary. 2M iterations pushes SHA-512 to 1.5 s, which starts to feel
sluggish; 100k is under 30 ms and leaves too much on the table. The full
default-settings encrypt+decrypt round trip in the tests took 0.37 s wall time.
Users on faster hardware, or protecting higher-value data, should raise it
(`-i 2000000`); the cost is paid once per file.

### 2. Which algorithm combinations belong together?

Recommended pairings (all are allowed by the tool; the first is the default):

| Cipher | Mode | KDF/MAC hash | Security level | Comment |
|---|---|---|---|---|
| AES-256 | GCM | SHA-256 | 256-bit | **Default.** AEAD, one key, hardware-accelerated. |
| AES-128 | GCM | SHA-256 | 128-bit | Same, slightly faster; fine for almost everything. |
| AES-256 | CBC-HMAC | SHA-512 | 256-bit | Use when GCM's 12-byte nonce / 2³² message limit is a concern. |
| AES-128 | CBC-HMAC | SHA-256 | 128-bit | Balanced legacy-compatible choice. |
| 3DES | CBC-HMAC | SHA-256 | ~112-bit | Legacy interop only. |

Rules used to pick these:
- **Match the hash's strength to the cipher's key size.** AES-128 ↔ SHA-256,
  AES-256 ↔ SHA-512, so the KDF chain isn't the weakest link (SHA-256 has 128-bit
  collision / 256-bit preimage strength; it's still adequate for AES-256 key
  derivation because only preimage resistance matters there, which is why
  AES-256-GCM + SHA-256 is an acceptable default — SHA-512 is the tidier pairing
  for CBC-HMAC because the MAC tag length then matches the 256-bit level).
- **GCM only with AES.** GCM needs a 128-bit block cipher; 3DES has 64-bit blocks,
  so the tool refuses `-c 3des -m gcm`.
- **3DES is deprecated** (NIST disallowed it after 2023; Sweet32 birthday attack at
  ~2³² blocks). The tool warns above 1 GiB and it should only be chosen for
  interoperability with old systems.
- **Never CBC without a MAC.** Unauthenticated CBC is malleable and enables
  padding-oracle attacks, which is why the only CBC mode offered is CBC-HMAC.

### 3. Key sizes for Km, Ke, Kh

| Key | Size | Why |
|---|---|---|
| Km | hash output length: 32 B (SHA-256), 64 B (SHA-512) | PBKDF2 produces its output in blocks of the hash length. Asking for exactly one block means one PBKDF2 pass, which is important: PBKDF2 re-runs the full iteration count for every extra output block, so a 64-byte Km under SHA-256 would double the cost for the defender but *not* for an attacker who only needs the first block to test a guess. Km only needs to carry as much entropy as the hash can deliver anyway. |
| Ke | cipher key length: 16 B (AES-128), 24 B (3DES), 32 B (AES-256) | Exactly what the cipher consumes. |
| Kh | hash output length: 32 B / 64 B | HMAC's key is internally padded to the block size (64/128 B); a key of the hash length is the RFC 2104 recommendation and any longer adds nothing. The HMAC tag is emitted at full length (32/64 B) rather than truncated. |

Ke and Kh are derived with a single PBKDF2 iteration and distinct fixed
"salt" strings, which gives two independent keys from Km (a cheap KDF-expand
step; HKDF-Expand would be the equivalent). For GCM, Ke is the PBKDF2 output
directly and is 16 or 32 bytes.

### 4. Order of elements in the binary output, and why

`metadata (header(24) ‖ salt(16)) | HMAC | IV | encrypted data`

- **Metadata first: a fixed-size, self-describing header, then the salt.**
  Magic + version let the reader reject foreign files immediately and let the
  format evolve. Cipher/mode/hash ids, iteration count and the three length
  bytes are what the reader needs *before* it can do anything else: they
  determine which KDF to run and where every later field starts. The
  ciphertext length in the header lets the parser check the total file size up
  front and reject truncated or padded files before spending 0.2 s on PBKDF2.
  The salt closes the metadata because it is the only other input to key
  derivation, which must happen before the MAC can be checked.
- **HMAC second, ahead of everything it protects.** The decryptor must verify
  before it decrypts, so the file is laid out in the order the decryptor uses
  it: read the metadata, derive the keys, read the expected HMAC, then check
  the remaining bytes against it. The tag's position and length are known from
  the header alone, without needing the ciphertext length.
- **IV immediately before the ciphertext it applies to.** The IV must be
  covered by the MAC (an attacker who flips IV bits flips the first plaintext
  block in CBC). Keeping IV and ciphertext adjacent means the HMAC input is
  just two ranges: everything before the HMAC field and everything after it.
- **Encrypted data last**, because it is the only variable-length field. All
  fixed-size fields are at fixed, computable offsets in front of it.
- **Cost of this order:** the HMAC is not known until encryption finishes, so
  the encryptor reserves the slot and fills it in afterwards. That needs the
  output in memory (or a seek back). It is free here because files are
  required to fit in memory anyway; a streaming tool would put the tag last.
- **MAC coverage = every byte except the HMAC field itself** (header, salt,
  IV, ciphertext). Covering the metadata isn't strictly required but costs
  nothing and stops an attacker from, e.g., swapping the cipher id or lowering
  the iteration count. For GCM, header ‖ salt are passed as AAD, the IV is
  bound by GCM itself, and the GCM tag occupies the HMAC position.

## Tests

`run_tests.sh` covers: round trips of all 10 cipher/mode/hash combinations on
binary, text, empty and block-aligned inputs; `-text` input; stdin/stdout piping
(including a binary blob with LF/CR/0x1A/NUL bytes that catches Windows
text-mode corruption); known-answer decryption of five `fixtures/*.enc` files
made on Linux, so a passing run on Windows proves cross-platform compatibility;
wrong password (no output file written); byte-flips in header, salt, HMAC/tag,
IV and ciphertext (first and last byte of each field) for both CBC-HMAC and
GCM; truncation and trailing garbage; an independent layout check that
re-derives Km/Ke/Kh, recomputes the HMAC and decrypts using only the `openssl`
command-line tool and the documented byte ranges; an independent GCM check
(openssl re-derives Ke and decrypts the ciphertext with plain AES-CTR, and
Python's `cryptography` AES-GCM verifies the tag with AAD = header ‖ salt;
the Python part is skipped if `python3-cryptography` isn't installed, giving
138 functional checks instead of 141); iteration counts above the default
(1,000,000 and 16,909,060 = 0x01020304, which uses all four bytes of the
header field), each round-tripped and checked against `openssl` PBKDF2 run
with exactly that count; header metadata
preservation; salt/IV randomness; SHA-256/512 against coreutils and the
`"abc"` test vector; 3DES+GCM refusal; input-file overwrite refusal; and a timed
default-settings run. The binary was also checked clean under ASan/UBSan.

### Invalid and unusual inputs (section 9b)

Every bad input must give exit code 1 with a message, never a crash, and no
output file: a 0-byte file, files shorter than the header, header-only and
salt-only files, correct magic followed by random bytes, and a valid file with
each header field corrupted in turn (version, cipher, mode, hash, salt/IV/tag
lengths, ciphertext length, iteration count of 0 and of 4,294,967,295, and
3DES claimed with GCM). Bad command lines are covered too: missing input,
directory as input, missing output folder, empty password, out-of-range or
non-numeric iteration count, unknown cipher, unknown command.

Unusual but valid inputs must round-trip: plaintext lengths on each side of
the block boundary for AES and 3DES, a 20 MiB file (more than one internal
16 MiB chunk), all-zero data, an input that is itself an encutil file, file
names with spaces, and passwords with spaces, non-ASCII characters, quotes or
300 characters.

These tests found one real bug: a file whose mode byte was neither CBC-HMAC
nor GCM was decrypted as CBC with the HMAC check skipped. Unknown modes are
now refused, and every non-GCM file goes through the HMAC check.

### Large files (`large_tests.sh`, opt-in via `make test-large`)

Round-trips 1 GiB and 2.5 GiB of random data in AES-256-GCM and
AES-256-CBC-HMAC, and checks that one flipped byte near the end is rejected.
Sizes are set with `LARGE_SIZES_MB="1024 4096"`, and
`LARGE_FILE=/path/to/file.iso` adds a file of your own. A size that doesn't
fit in free memory or disk is skipped. Sample output is in
`large_test_output.txt`.

### Limits

| Limit | Value | Reason |
|---|---|---|
| File size | Bounded by RAM: about 2.2x the file size must be free | Input and output are both held in memory (allowed by the assignment) |
| AES-GCM | About 64 GiB per file, refused above that | GCM's limit for one key and IV |
| 3DES | Warning above 1 GiB | 64-bit block (Sweet32) |
| Iterations | 1,000 to 2,147,483,647 | Lower bound is a safety floor; upper bound is OpenSSL's `int` |
| Password | 1 to 511 characters at the prompt; empty is refused | Prompt buffer size |
| Empty input | Allowed | Encrypts to a valid file and decrypts back to 0 bytes |

Earlier versions passed the whole file to OpenSSL in one call, whose length is
a 32-bit `int`, so files of 2 GiB or more failed (GCM) or crashed (CBC). Data
is now fed in 16 MiB chunks.

### Performance and memory section (`perf_tests.sh`, Linux only)

| Step | Tool | What it shows |
|---|---|---|
| 12a | `/proc/cpuinfo` | CPU model and crypto instructions (AES-NI, SHA-NI, AVX2) |
| 12b | `openssl speed` | Raw cipher/hash throughput, the ceiling encutil can't exceed |
| 12c | `hyperfine` | PBKDF2 cost at 600k iterations, mean ± stddev over 5 runs |
| 12d | `hyperfine` | End-to-end MB/s for each cipher/mode on a 64 MiB file |
| 12e | `perf stat` | Task-clock (and cycles/instructions on bare metal) for the default settings |
| 12f | `perf record` | Which libraries and functions the time goes to |
| 12g | `valgrind` | Memory errors and definite leaks, including the wrong-password error path |

Timings depend on the machine, so they're reported, not asserted. The
pass/fail checks are properties that should hold on any hardware: the default
KDF costs at least 50 ms, SHA-512 costs more per iteration than SHA-256,
AES-GCM beats 3DES and keeps pace with AES-CBC-HMAC, PBKDF2 dominates
small-file time, and valgrind reports nothing. Valgrind found one real leak
during development (the `hash` command didn't free its input), now fixed.

### What the profiling shows

Results from the build machine (2-core Xeon VM @ 2.1 GHz with AES-NI and
SHA-NI, OpenSSL 3.0.13). Hardware cycle counters aren't exposed in this VM;
they show up on a normal Ubuntu install.

**Key derivation.** hyperfine measured 175 ± 13 ms (SHA-256) and
348 ± 36 ms (SHA-512) at 600,000 iterations, matching `encutil bench`.
`perf record` puts 83% of samples in libcrypto, but much of that isn't
SHA-256 itself: `EVP_MD_CTX_copy_ex`, `malloc`/`free` and `OPENSSL_cleanse`
are each in the top five. That's OpenSSL 3.0's per-iteration HMAC
bookkeeping. An attacker using an optimized cracker (e.g. hashcat on a GPU)
doesn't pay that overhead, so each guess costs them less than our wall-clock
time suggests. That is one more reason not to go below 600,000.

**Bulk encryption, 64 MiB, end to end:**

| Mode | Encrypt | Decrypt | `openssl speed` raw |
|---|---|---|---|
| AES-128-GCM | ~470 MB/s | | ~14,000 MB/s |
| AES-256-GCM | ~405–475 MB/s | ~490 MB/s | ~12,000–14,000 MB/s |
| AES-256-CBC-HMAC | ~245–260 MB/s | ~280–315 MB/s | ~1,200 MB/s (CBC only) |
| 3DES-CBC-HMAC | ~25–27 MB/s | | ~27–29 MB/s |

- **AES-GCM is I/O-bound, not crypto-bound.** perf shows ~80% of time in the
  kernel (page faults, copying file data) and only ~15% in libcrypto. With
  AES-NI and carry-less multiply, the cipher is no longer the bottleneck.
- **CBC-HMAC is about half the speed of GCM.** CBC encryption is inherently
  serial (each block depends on the previous one), and the HMAC is a second
  pass over the data. CBC decryption is parallelizable, which is why it
  measures faster than CBC encryption.
- **3DES is CPU-bound and ~15–20× slower.** 85% of samples are in
  `DES_encrypt2`, with no hardware acceleration. Together with the 64-bit block
  (Sweet32), this backs up the recommendation to use it only for legacy interop.
