"""
SHA-256 hash function — software reference model
FIPS 180-4, §6.2.2: iterative compression over padded 512-bit blocks.

Byte ordering is big-endian throughout, matching the hardware RTL:
  data_in[511:480] is the first 32-bit message word W[0].

API
---
  digest(msg: bytes) -> bytes   32-byte (256-bit) SHA-256 digest
"""

# ── Constants ──────────────────────────────────────────────────────────────────

# Round constants K[0..63]  (first 32 bits of the fractional parts of the
# cube roots of the first 64 primes — FIPS 180-4 §4.2.2)
_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# Initial hash values H0..H7  (first 32 bits of the fractional parts of the
# square roots of the first 8 primes — FIPS 180-4 §5.3.3)
_IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

_M32 = 0xFFFFFFFF   # 32-bit modular mask


# ── Primitives ─────────────────────────────────────────────────────────────────

def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _M32


# ── Message schedule σ functions (FIPS 180-4 §4.1.2) ──────────────────────────

def _lsig0(x):          # σ0 = ROTR7  ⊕ ROTR18 ⊕ SHR3
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)

def _lsig1(x):          # σ1 = ROTR17 ⊕ ROTR19 ⊕ SHR10
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)


# ── Compression round Σ / Ch / Maj (FIPS 180-4 §4.1.2) ───────────────────────

def _usig0(x):          # Σ0 = ROTR2  ⊕ ROTR13 ⊕ ROTR22
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)

def _usig1(x):          # Σ1 = ROTR6  ⊕ ROTR11 ⊕ ROTR25
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)

def _ch(x, y, z):       # Ch  = (x ∧ y) ⊕ (¬x ∧ z)
    return (x & y) ^ (~x & z) & _M32

def _maj(x, y, z):      # Maj = (x ∧ y) ⊕ (x ∧ z) ⊕ (y ∧ z)
    return (x & y) ^ (x & z) ^ (y & z)


# ── Padding (FIPS 180-4 §5.1.1) ───────────────────────────────────────────────

def _pad(msg: bytes) -> bytes:
    bit_len = len(msg) * 8
    out     = bytearray(msg)
    out.append(0x80)
    while len(out) % 64 != 56:
        out.append(0x00)
    out += bit_len.to_bytes(8, 'big')
    return bytes(out)


# ── Block compression (FIPS 180-4 §6.2.2) ─────────────────────────────────────

def _compress(state: list, block: bytes) -> list:
    # Step 1: build message schedule W[0..63]
    w = [int.from_bytes(block[i*4 : i*4+4], 'big') for i in range(16)]
    for t in range(16, 64):
        w.append((_lsig1(w[t-2]) + w[t-7] + _lsig0(w[t-15]) + w[t-16]) & _M32)

    # Step 2: initialise working variables
    a, b, c, d, e, f, g, h = state

    # Step 3: 64 compression rounds
    for t in range(64):
        t1 = (h + _usig1(e) + _ch(e, f, g) + _K[t] + w[t]) & _M32
        t2 = (_usig0(a) + _maj(a, b, c)) & _M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _M32, c, b, a, (t1 + t2) & _M32

    # Step 4: add back initial state (mod 2^32)
    return [(s + v) & _M32 for s, v in zip(state, [a, b, c, d, e, f, g, h])]


# ── Public API ─────────────────────────────────────────────────────────────────

def digest(msg: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of msg (arbitrary length)."""
    padded = _pad(msg)
    state  = list(_IV)
    for blk in range(0, len(padded), 64):
        state = _compress(state, padded[blk : blk+64])
    return b''.join(s.to_bytes(4, 'big') for s in state)


# ── Self-test ──────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    # FIPS 180-4 §B.1 examples and NIST byte-oriented test vectors
    _VECTORS = [
        (b'',
         'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
        (b'abc',
         'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'),
        (b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
         '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'),
    ]

    all_ok = True
    for msg, expected in _VECTORS:
        got    = digest(msg).hex()
        ok     = got == expected
        label  = f'SHA256({msg!r})' if len(msg) < 20 else f'SHA256(<{len(msg)}-byte msg>)'
        print(f"{'PASS' if ok else 'FAIL'}  {label}")
        if not ok:
            all_ok = False
            print(f'       got {got}')
            print(f'       exp {expected}')

    print()
    print('All tests passed.' if all_ok else 'One or more tests FAILED.')
