# SHA-256 — RTL Core + Software Reference Model

Iterative SHA-256 hash core with a companion Python software model.
Both implement FIPS 180-4 exactly — the Python model can generate golden vectors
and cross-check the hardware.

---

## Features

| | |
|---|---|
| Standard | FIPS 180-4 |
| Digest size | 256 bits |
| Block size | 512 bits (one padded block per invocation) |
| Architecture | Iterative — one compression round per clock cycle |
| Latency | 64 cycles per block |
| Language | SystemVerilog-2012, no functions or tasks |
| Simulator | Icarus Verilog (`iverilog`) |
| Vectors | FIPS 180-4 §B, NIST byte-oriented test suite |

---

## Repository layout

```
sha256/
├── hardware/
│   ├── rtl/
│   │   ├── sha256_round.sv    one compression step (purely combinational)
│   │   └── sha256.sv          top-level iterative core
│   └── sim/
│       └── sha256_tb.sv       FIPS self-checking testbench
├── software/
│   └── sha256.py              Python reference model
├── Makefile
├── LICENSE
└── README.md
```

---

## Quick start

**RTL simulation**
```
make sim
```
Expected output:
```
PASS  SHA256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
PASS  SHA256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

PASS – SHA-256 all vectors correct
```

**Python model**
```
make sw
```
Expected output:
```
PASS  SHA256(b'')
PASS  SHA256(b'abc')
PASS  SHA256(<56-byte msg>)

All tests passed.
```

**Clean build artefacts**
```
make clean
```

---

## Hardware architecture

SHA-256 uses a 64-round compression function whose message schedule has a
recurrence that prevents straightforward register-retiming into a fully pipelined
design without significant area overhead.  The iterative approach taken here is
the standard choice for area-efficient SHA-256 hardware and what all major open-
source cores use.

```
data_in[511:0] ─► [load W[0..15], init a..h = IV]
                           │
                     round = 0
                           │
                    ┌──────▼──────┐
                    │ sha256_round │  ◄─ K[round] (combinational ROM)
                    │  (comb.)    │  ◄─ W[round]  (w_sched[0])
                    └──────┬──────┘
                           │  new a..h
                    ┌──────▼──────┐
                    │  registers  │  + slide message schedule window
                    └──────┬──────┘
                           │
                     round < 63 ──► round++
                           │
                     round = 63
                           │
                    hash_out = IV + {a..h}   valid = 1
```

- `sha256_round` is entirely combinational: all operations — the Σ, σ, Ch, and
  Maj functions — are expressed as `wire` declarations and `assign` chains with
  no SystemVerilog functions or tasks.
- The message schedule is maintained as a 16-word sliding window (`w_sched`).
  At each cycle the window shifts left by one position and the next scheduled
  word W[t+16] is computed combinatorially from the current window contents
  using the σ0/σ1 expansion.
- The round constant K[t] is a 64-entry combinational ROM implemented as a
  `case` statement (`always_comb`), which synthesises to a pure MUX tree.

---

## Software model

`software/sha256.py` implements the same algorithm in Python:

```python
from software.sha256 import digest

h = digest(b'abc')
print(h.hex())
# ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Padding and multi-block processing are handled internally; the function accepts
arbitrary-length byte inputs.  Big-endian byte order throughout, matching the
RTL's `data_in[511:480] = W[0]` convention.

---

## Test vectors

| Message | SHA-256 digest |
|---|---|
| `""` (empty) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `"abc"` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"` | `248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1` |

All vectors verified against `sha256sum`, `openssl dgst -sha256`, and Python `hashlib`.

---

## References

- FIPS 180-4 — *Secure Hash Standard (SHS)*, NIST, 2015
