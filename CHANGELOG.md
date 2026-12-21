# Changelog

All notable changes to PKCrypt are documented here. This project follows
[Semantic Versioning](https://semver.org/) (MAJOR.MINOR.PATCH).

## [Unreleased]

### Added (post-quantum)

- **Post-quantum hybrid encryption** (X25519 + ML-KEM-768, NIST FIPS 203) in
  Python and C++. `pkcrypt pq-pubkey <ed25519 private key>` writes a one-line
  `.pqpub` public key. Files encrypted to it use the new `PKCRYPT\x04`
  container and need both key exchanges broken to be read. The recipient
  decrypts with the same OpenSSH private key; the ML-KEM-768 keypair is derived
  from the Ed25519 seed with HKDF-SHA256. Requires `cryptography` with ML-KEM
  (tested with 49.0) and, for C++, OpenSSL 3.5 or later.
- **Quantum-safe by default.** `encrypt` refuses a plain Ed25519 or RSA key
  and prints step-by-step instructions for the recipient to make a `.pqpub`. A
  `.pqpub` next to the `.pub` (same name) is used automatically, after checking
  it belongs to the same key. `--classic` still encrypts to a plain key, with a
  warning that the file is not quantum-safe. **Breaking:** scripts that encrypt
  to a plain `.pub` need `--classic` or a `.pqpub`.
- **CryptFile Mac app and Swift engine support `.pqc`** (macOS 26+, CryptoKit
  ML-KEM-768): encrypt to a `.pqpub` key, decrypt `.pqc` with the usual Ed25519
  key, and make your own `.pqpub` (Decrypt tab → Create Quantum-Safe Public
  Key…). Plain keys are refused unless "Encrypt without quantum protection" is
  ticked. Verified byte-identical with the C++ binary (`.pqpub` and containers
  both ways) and against the shared known-answer vectors.
- **`.pqc` extension** ("Post Quantum Crypt") for quantum-safe files;
  `--classic` files keep `.pkcrypt`. Decrypt strips either and reads the type
  from the header, not the name.
- **Tests:** `tests/test_hybrid.py` covers known-answer vectors for the key
  derivation, round trips, wrong-key and header-tamper rejection, the CLI, and
  C++ / Python interop in every direction.

### Changed

- **Licensed under the Apache License 2.0.** Includes an explicit patent
  grant and patent-retaliation clause, requires modified files to be marked,
  and keeps the project names out of the grant. A `NOTICE` file and an
  `SPDX-License-Identifier: Apache-2.0` header in every source file were added.

### Added

- **RSA SSH recipient keys** in Python and C++, alongside Ed25519. Supports
  OpenSSH RSA keys of at least 2048 bits, including RSA-4096, for files and
  folders. Encryption needs only the recipient's public key.
- **RSA container format** (`PKCRYPT\x03`): RSA-OAEP with SHA-256 and
  MGF1-SHA-256 wraps a fresh 32-byte session key; the payload uses chunked
  AES-256-GCM or XChaCha20-Poly1305 with an authenticated header.
- **Passphrase-protected RSA private keys** via `decrypt --passphrase` in both
  implementations. C++ RSA encryption/decryption requires OpenSSL 3 libcrypto;
  Ed25519 remains available without OpenSSL.
- **RSA verification:** Python tests in `tests/test_rsa.py` cover key loading,
  round trips, both payload ciphers, wrong-key rejection, tamper detection,
  files and folders. A separate end-to-end test with a freshly generated,
  passphrase-protected RSA-4096 key verified C++ → Python, C++ → C++, and
  Python → C++ decryption of a 2.56 MB binary payload, with byte-identical
  results and no passphrase echo at the C++ terminal prompt.
- **`encrypt --skip-large`** (Python and C++): when encrypting a folder, leave
  out files too large for its ZIP archive instead of failing. Each one is named
  in a warning, the summary counts them, and their folders are still kept.
  Flags may go anywhere on the command line.

### Fixed

- **CryptFile no longer shows private key text.** Choosing a private key in
  Decrypt built the identity summary from the key file's text, which for an
  unencrypted OpenSSH key displayed part of its base64 body. Comments are now
  read only from single-line public keys, and the private-key summary shows
  the fingerprint of its public half (matching the `.pub` file).
- **Swift engine hardening:** malformed RSA public numbers are refused
  (n odd, e odd, 3 ≤ e < n), an RSA-unwrapped session key must be exactly
  32 bytes, and XChaCha20 decryption checks key and nonce lengths before
  passing buffers to libsodium.
- **No keys in the repository.** The Swift tests generate their throwaway
  keys and test containers at run time instead of using committed fixtures.
- **`bcrypt` is now a declared dependency.** `cryptography` needs it to open
  passphrase-protected OpenSSH keys, so a clean `pip install` could not run
  `decrypt --passphrase` ("Need bcrypt module", exit 2). This was the CI failure.
- **Malformed RSA public keys are refused (C++).** The C++ CLI now applies the
  checks Python already did (n odd, e odd, 3 ≤ e < n) when loading a recipient
  key and again before encrypting. A bogus key such as e = 1 makes RSA-OAEP the
  identity, so the wrapped session key would have been readable by anyone. Both
  tools exit 2 (unusable key).
- **Oversized folders fail immediately.** A file over the classic-ZIP limit
  (4 GiB in C++, 2 GiB in Python) or more than 65,534 entries is caught before
  anything is compressed; previously C++ failed only after compressing 4 GiB.
- **Python never writes ZIP64.** `zipfile` used ZIP64 for members over 2 GiB,
  which the C++ reader refuses; Python now writes only classic ZIP, and its
  limit errors are reported normally instead of as a traceback.
- **Entry-count off-by-one (C++):** the writer allowed 65,535 entries, which is
  the ZIP64 sentinel its own reader rejects; the limit is now 65,534.
- **Encrypting a folder into a file inside it** (e.g. `encrypt key.pub . out.pkcrypt`)
  no longer packs the in-progress output into the archive, in either
  implementation; the output is recognised by device and inode.

## [2.1.0] - 2026-10-30

### Added

- **C++ binary now decrypts passphrase-protected private keys.** `pkcrypt decrypt
  --passphrase <key> <file>` prompts for the passphrase at a terminal (never
  echoed or stored) and unlocks the key, matching the Python CLI. It uses an
  **in-house `bcrypt_pbkdf`** (OpenSSH's private-key KDF, reimplemented from
  OpenBSD's reference) and **AES-CTR** to decrypt the key's private blob:
  - **OpenSSL** (libcrypto) is used for AES when the build finds it
    (`pkg-config openssl`), so it is hardware-accelerated and side-channel
    hardened;
  - otherwise an **in-house AES-128/192/256 + CTR** fallback is compiled in, so
    the binary still builds and works without OpenSSL. Both backends are
    validated against the NIST SP 800-38A vectors and against keys generated by
    `ssh-keygen`.
  - Supports `aes128-ctr` / `aes192-ctr` / `aes256-ctr` (the modern
    `ssh-keygen -t ed25519` default). Other ciphers are rejected with a clear
    message pointing back to the Python CLI.
  - The recovered `seed` (Ed25519 private key) is verified byte-for-byte against
    `ssh-keygen`'s own passphrase removal and the recovered public key against
    `ssh-keygen -y`.
- **Tests**: new `tests/test_passphrase.py` (via a sanitized `ssh_harness`) and
  passphrase end-to-end cases in `tests/test_cpp_interop.py` (self round-trip and
  cross-language, wrong-passphrase and missing-passphrase rejection).



### Added

- **Encrypt whole folders.** `pkcrypt encrypt <pub> <folder>` packs the folder
  into a compressed ZIP archive inside a single `.pkcrypt`; `decrypt` recreates
  the folder. Works in both implementations and across them.
  - **In-house C++ ZIP and DEFLATE** (`src/zip.cpp`, `src/deflate.cpp`,
    `src/inflate.cpp`, `src/crc32.cpp`), written from RFC 1951 and the PKWARE
    APPNOTE with no third-party code. Compression ratio is on par with zlib's
    default level. Python uses the standard library's `zipfile`/`zlib`.
  - **Safe extraction** of untrusted archives in both implementations: path
    traversal, symlinks, special files, duplicate names and overlapping entries
    (zip bombs) are rejected; sizes and CRC-32s are enforced; free disk space is
    checked first; output is extracted to a temp folder and renamed into place
    only on success, never over an existing path.
  - Symbolic links and special files in a folder are skipped with a warning.
    Extracted files are `0600` (`0700` if executable), folders `0700`, with
    modification times restored.
  - **Payload type byte** in the container header (`0x00` file, `0x01` folder
    archive), authenticated with the rest of the header, so a `.zip` encrypted
    as a file is never auto-extracted.
- **Verification against independent implementations**: the C++ DEFLATE is
  tested against zlib in both directions and by differential fuzzing, and its
  ZIP output against Python's `zipfile`, through a test harness built with
  AddressSanitizer and UBSan.
- Interoperable **C++ implementation** (`src/`, `include/`, `Makefile`):
  - Produces and consumes the **same file format** as the Python version, so
    the C++ and Python tools can decrypt each other's files interchangeably.
  - Uses libsodium (X25519 ECDH + HKDF-SHA256 + AES-256-GCM) matching the
    Python scheme exactly.
  - **Own base64 encoder/decoder** (`src/base64.cpp`, `include/pkcrypt/base64.h`)
    written in-house, verified byte-for-byte against the reference (Python
    `base64`) over real OpenSSH keys, all input-length classes, padding
    variants, and embedded newline wrapping.
  - `make test` runs a cross-language interop suite
    (`tests/test_cpp_interop.py`).
- **v2 container format** (`PKCRYPT\x02`) with, interoperably in both Python and
  C++:
  - **Chunked encryption** — plaintext is split into 1 MiB chunks, each encrypted
    with a distinct per-chunk nonce, so the format supports arbitrarily large
    files without a single AEAD message limit.
  - **Authenticated header** — the fixed header (magic, cipher byte, ephemeral
    key, base nonce, chunk size) is passed as associated data (AAD) to every
    chunk, so any tampering with the header fails the authentication tag.
  - **Cipher byte** selects AES-256-GCM (`0x00`) or XChaCha20-Poly1305 (`0x01`),
    the latter as a fallback for CPUs without AES hardware acceleration
    (C++ uses libsodium; Python binds libsodium for XChaCha20).
  - **Truncation-resistant** — each chunk's AAD also carries a final-chunk flag,
    so cutting the file at a chunk boundary, or appending to it, fails
    decryption instead of silently yielding a shorter or longer plaintext.
  - **Empty files** are encoded as one empty final chunk and round-trip in both
    implementations.
- **Streaming encrypt/decrypt** in both implementations: files and folders are
  read, compressed, encrypted and written chunk by chunk, so memory use stays
  flat regardless of size (the C++ binary peaks at a few MiB for a 300 MB file
  or a 400 MB folder). Decrypted output is only published once every chunk
  (including the final one) has verified.
  - C++: `StreamEncryptor`/`StreamDecryptor`, a streaming `DeflateStream` and
    inflater, a ZIP writer using data descriptors, and a ZIP reader working on
    a file with positioned reads; output is written via an atomic, no-clobber
    temp file.
- **Chunk size limit:** decryptors reject a header `chunk_len` above 16 MiB,
  since one chunk is buffered and the value comes from the sender.
- **`decrypt --salvage`** in both implementations: recover what still verifies
  from a damaged file instead of refusing it. With one bad file inside an intact
  folder, every other file is recovered; with a damaged or truncated container,
  every file stored entirely within the verified chunks is (found by scanning
  the archive's local headers, since its index is at the end); a single file
  comes back as its verified start. Only authenticated data is ever written,
  the result goes to `<name>.partial` with exit status 3, and every safety rule
  still applies per file.
- **Large-input tests** (`make test-large`, opt-in): 1 GiB of deterministic
  repeating patterns (`tests/make_test_data.py`) through every C++/Python
  combination, as a file and as a folder, checked by SHA-256 with memory
  ceilings and a corrupted-copy rejection check. Multi-file folders are also
  tested across languages with container damage and per-file corruption.
- **Tamper-resistance test suite** (`tests/test_integrity.py`): verifies at
  the library level, across both ciphers and both payload types, that
  reordering, replaying, dropping, truncating, splicing, or bit-flipping any
  chunk, and editing any single header byte, is rejected - the core
  integrity guarantee. Added after an adversarial testing pass that also
  confirmed the decrypter leaves no output on any rejected input.

### Changed

- Expanded `README.md` into a detailed guide covering quick start, install for
  both implementations, full usage and workflow, the crypto design, the on-disk
  file format specification, threat model and security considerations,
  interoperability, development/testing, troubleshooting, project layout,
  roadmap, and license/attribution.
- Replaced the previously vendored third-party `tobiaslocker/base64` header with
  our own in-house base64 implementation (no bundled third-party code remains).
- Added author attribution (Warren Zajac) to file headers, comments, and pyproject
  metadata across the codebase.
- **Pure-Python private-key conversion** — the Ed25519 seed → X25519 private key
  (SHA-512 + bit-clamping) no longer requires libsodium; the public-key
  conversion still uses libsodium, now located robustly via
  `ctypes.util.find_library("sodium")`.

### Security

- **File permissions** — all output files (encrypted containers and decrypted
  plaintext) are now written with restrictive `0600` permissions in both the
  Python and C++ implementations, so decrypted plaintext is never world-readable.
- **No silent overwrite / atomic writes** — writing to an existing output path is
  refused rather than silently overwriting it, and writes go to a temp file that
  is atomically linked into place, so a crash can never leave a half-written or
  partial file. Applies to both Python and C++.
- **Passphrase-key guidance** — the README and C++ `--help` no longer advise
  stripping a key's passphrase (`ssh-keygen -p -f ... -N ""`). They now point
  passphrase-protected-key users to the Python CLI's `decrypt --passphrase`.
- **C++ private-key validation** — the parser now confirms the redundant public
  key stored in an OpenSSH private key matches the seed, and wipes the raw seed
  buffers from memory after parsing.

### Removed

- **Breaking:** v1 (`PKCRYPT\x01`) containers written by 1.0.0 can no longer
  be decrypted, by either implementation.

### Fixed

- **Terminal-escape injection via archive filenames** (both implementations):
  a member name inside an encrypted folder is attacker-controlled, and names
  were printed to the terminal (errors, skipped/lost reports) without
  sanitizing, so a crafted `.pkcrypt` could emit terminal escape sequences when
  decrypted. Two layers of defense now: member names containing C0 control
  bytes or DEL are **rejected** outright (archives are refused on extract and
  never produced on encrypt, in both implementations), and every name/message
  is additionally **escaped at display time** (control bytes shown as `\xHH`),
  leaving UTF-8 filenames readable. Found by the C++ CTF fuzzing pass; covered
  by new tests in `tests/test_archive.py`.
- **base64 decoder undefined behavior** (C++): the 6-bits-per-character
  accumulator was a signed `int` that was shifted left and never masked, so it
  overflowed after a few non-zero characters - undefined behavior on every SSH
  key the C++ tool parsed, benign only by chance at `-O2`. It now uses unsigned
  arithmetic and masks to the bits actually read; output is unchanged. Found by
  fuzzing the CLI under UBSan; base64 is now covered by the sanitized test
  harness (`tests/test_base64.py`), checked against Python's `base64`.
- **Exit codes** now match the documented scheme in both implementations:
  `1` failed, `2` usage or unreadable key (C++ returned 1), `3` partial result.
  Python returned 2 for decryption failures; it now returns 1.
- **Python decrypt** now rejects truncated/too-short containers with a clear
  "too short" error instead of a less helpful one.
- **Unified test command** — `make test` (and CMake `check`) now run BOTH the
  Python unit suite and the C++ interop suite in one command.
- **README threat model** now explicitly states that sender identity is not
  verified (anyone with your public key can encrypt to you; signing is future
  work).

## [1.0.0] - 2026-10-28

### Added

- `pkcrypt encrypt <recipient.pub> <file>` — encrypt a file so only the holder
  of the recipient's Ed25519 SSH private key can decrypt it. Needs only the
  recipient's **public** key.
- `pkcrypt decrypt <private.key> <file.pkcrypt>` — decrypt on the recipient's
  machine with their **private** key.
- Hybrid encryption scheme: fresh ephemeral X25519 keypair → ECDH → HKDF-SHA256 →
  AES-256-GCM (authenticated encryption).
- Ed25519 → X25519 key conversion via libsodium's reference implementation
  (`crypto_sign_ed25519_{pk,sk}_to_curve25519`), matching OpenSSH.
- OpenSSH key parsing (public and private, including passphrase-protected keys
  via `--passphrase`) using the `cryptography` library.
- Container format: `PKCRYPT\x01 | ephemeral_pub | nonce | ciphertext+tag`.
- Wrong-key and tamper detection (AES-GCM authentication).
- Non-clobbering output paths.
- Packaging (`pyproject.toml`) exposing the `pkcrypt` command.
- Test suite (`tests/test_roundtrip.py`) covering round-trips, wrong-key rejection,
  tamper detection, and non-deterministic ciphertext.
- `README.md` documenting usage, design, and security notes.
