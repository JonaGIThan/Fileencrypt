# fileencrypt

A command-line file encryption/decryption tool written in C++.

## What it does

`fileencrypt` takes a password and a file, and encrypts or decrypts it using
a keystream derived from that password. Encryption and decryption are the
same operation (XOR), so running it twice with the same password on an
encrypted file restores the original.

```
./fileencrypt -e -i secret.txt -o secret.enc -p "my-password"
./fileencrypt -d -i secret.enc -o secret.txt -p "my-password"
```

## How it works

1. **Key derivation** — the password is hashed into a 64-bit seed using
   FNV-1a, a simple, well-known non-cryptographic hash function.
2. **Keystream generation** — that seed feeds a SplitMix64 pseudorandom
   generator, which expands it into a long, well-mixed byte stream. The
   same password always produces the same keystream.
3. **Encryption** — each byte of the file is XORed with the corresponding
   byte of the keystream. Because XOR is its own inverse, applying the
   same keystream a second time reverses the operation.

## Design goals

This project was built to demonstrate core C++ skills relevant to
systems-level and security-adjacent software engineering:

- Binary file I/O (`ifstream`/`ofstream` in binary mode)
- CLI argument parsing without external libraries
- Bitwise operations and manual byte-buffer manipulation
- Basic cryptographic concepts: key derivation, symmetric stream ciphers,
  deterministic PRNGs

## A note on security

This is an educational project, not a production security tool. FNV-1a and
SplitMix64 are fast, well-mixed, and deterministic — good properties for
this demonstration — but they are **not cryptographically secure** in the
way a real cipher (AES-GCM, ChaCha20-Poly1305, etc.) is. A real-world tool
would use a vetted library (e.g. OpenSSL, libsodium) rather than a
from-scratch stream cipher. This project intentionally implements the
cipher by hand to show the underlying mechanics rather than treating
encryption as a black box.

## Building

Requires a C++17 compiler.

```
g++ -std=c++17 -Wall -Wextra -O2 -o fileencrypt src/main.cpp
```

## Usage

```
fileencrypt - simple educational file encryption tool

Usage:
  ./fileencrypt -e -i <input> -o <output> -p <password>   Encrypt a file
  ./fileencrypt -d -i <input> -o <output> -p <password>   Decrypt a file

Options:
  -e            Encrypt mode
  -d            Decrypt mode
  -i <file>     Input file path
  -o <file>     Output file path
  -p <password> Password used to derive the keystream
```

## Example

```
$ echo "top secret notes" > notes.txt
$ ./fileencrypt -e -i notes.txt -o notes.enc -p "correct-horse-battery"
Encrypted notes.txt -> notes.enc (18 bytes)

$ ./fileencrypt -d -i notes.enc -o notes_out.txt -p "correct-horse-battery"
Decrypted notes.enc -> notes_out.txt (18 bytes)

$ diff notes.txt notes_out.txt && echo "Files match"
Files match
```
