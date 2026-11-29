# libgost

Portable C99 implementations of the Russian GOST cryptographic standards,
written for microcontrollers first and usable anywhere through a small
shared-library API.

| Algorithm | Standard | Files |
|---|---|---|
| Kuznyechik block cipher | GOST R 34.12-2015 (RFC 7801) | `kuznyechik.c/.h` |
| CTR, MAC (OMAC/CMAC) | GOST R 34.13-2015 | `gost3413.c/.h` |
| MGM authenticated encryption | R 1323565.1.026-2019 (RFC 9058) | `gost3413.c/.h` |
| Streebog-256/512 hash | GOST R 34.11-2012 (RFC 6986) | `streebog.c/.h` |
| HMAC, KDF_GOSTR3411_2012_256 | R 50.1.113-2016 (RFC 7836) | `streebog.c/.h` |
| Signatures, 256-bit curves | GOST R 34.10-2012 (RFC 7091) | `gost3410.c/.h` |
| VKO_GOSTR3410_2012_256 key agreement | R 50.1.113-2016 (RFC 7836) | `gost3410.c/.h` |

## Status

This is an independent implementation, **not a certified one**: it has not
been evaluated by any certification body, and it is meant for interoperable
use, research and demonstration. Please read the limits below before relying
on it.

- Every algorithm is checked against the official test vectors from the
  standards and the RFCs (see "Testing").
- Encodings match gost-engine / OpenSSL and the RFCs, so data interoperates
  with other GOST implementations.
- Control flow never depends on secret data, and elliptic-curve scalar
  multiplication uses complete addition formulas and a Montgomery ladder.
  Table lookups (the S-box, GF(2^8) exp/log, Streebog tables) are indexed by
  secret data, so the code is **not** constant-time against cache-timing
  attacks on processors with data caches. On cacheless microcontrollers this
  is generally not exploitable.

## Building

```
make         # test programs and the shared library
make test    # all known-answer tests (Streebog in both table variants)
make lib     # libgost.dylib (universal arm64 + x86_64) or libgost.so
make bench   # rough throughput on the host
make tables  # regenerate the constant tables (outputs are committed)
make vectors # regenerate curve constants and 34.10 vectors (needs python3)
```

The sources have no dependencies beyond the C standard library. To embed
them in a firmware, copy the `.c/.h` files you need; the modules are
independent except that `streebog.c` and `gost3410.c` use `gost_memzero()`
from `kuznyechik.c`, and `gost3410.c` uses Streebog.

| Module | Code + tables (approx.) |
|---|---|
| Kuznyechik + modes | 2.8 KB tables, branch-free GF(2^8) arithmetic |
| Streebog | 16 KB table, or about 0.8 KB with `STREEBOG_SMALL` |
| GOST R 34.10 + VKO | about 7 KB, 32-bit limbs |

Build options can be given as `-D` flags or in an optional `gost_config.h`
on the include path (for build systems without per-file defines).

## Shared library

`libgost` exports only the documented API in [`gost_api.h`](gost_api.h):
`int32_t` result codes, byte buffers with `size_t` lengths, no structs passed
by value, thread-safe, with a built-in known-answer self-test and the
operating system's random number generator. It is designed to be called from
other languages; see [LIBGOST.md](LIBGOST.md) for the reference and
[`xojo/`](xojo/) for a Xojo module and a ready-made demo project.

## Byte order

- Kuznyechik and its modes use the standards' notation (byte 0 = most
  significant), so test vectors can be copied from the documents as written.
- Streebog uses the byte-array convention of protocols and other
  implementations; the values printed in GOST R 34.11-2012 / RFC 6986 are
  their byte-reverse.
- GOST R 34.10: private key, public key coordinates (X || Y), UKM and digest
  are little-endian; the signature is S || R, each big-endian.

## Testing

| Test | Vectors |
|---|---|
| `test_gost.c` | GOST R 34.12-2015 A.1, GOST R 34.13-2015 A.1 (ECB, CTR, MAC), RFC 9058 A.1 |
| `test_streebog.c` | GOST R 34.11-2012 / RFC 6986, R 50.1.113-2016 / RFC 7836 (HMAC, KDF), plus incremental-update checks |
| `test_gost3410.c` | RFC 7091 section 7, paramSetB vectors, negative tests, round trips |
| `test_api.c` | the whole public API, against the shared library |

No official vectors exist for signatures or VKO on
id-tc26-gost-3410-12-256-paramSetB. `tools/gost3410_ref.py` is an
independent Python reference that first checks itself against every official
vector available (RFC 7091, and VKO 256/512 from R 50.1.113-2016 on the
512-bit curve), and only then generates the paramSetB vectors used by
`test_gost3410.c`.

## Meshtastic

libgost provides the GOST channel cipher suite of a Meshtastic firmware build
(Kuznyechik-MGM, with the channel key derived from the PSK by
KDF_GOSTR3411_2012_256). [`tools/mesh-cipher.py`](tools/mesh-cipher.py)
switches the channels of boards running that firmware between AES and GOST,
over USB serial:

```
tools/mesh-cipher.py status                        # every board plugged in
tools/mesh-cipher.py gost PORT [PORT ...]          # e.g. /dev/cu.usbmodem1101
tools/mesh-cipher.py aes  PORT [PORT ...]
```

It switches channel 0 by default (`--ch N`, `--all-ch` for others), keeps the
PSK unless given `--psk random|base64:...|hex:...`, and reads every board back
to verify the change. A GOST channel has a different channel hash, so switch
every node of a mesh together. GOST needs a PSK: an empty one is refused, and
the public default key only goes with `--force`. The script needs a
`meshtastic` Python package that knows `ChannelSettings.cipher_suite`; set
`MESHTASTIC_GOST_PYTHON` to its interpreter, or have it behind a
`meshtastic-gost` command.

## Acknowledgement

This project started from Evgeny Drobotun's
[kuznechik](https://github.com/drobotun/kuznechik), a Kuznyechik
implementation accompanying his article in Xakep. libgost is a complete
rewrite and contains none of its code.

## License

GPL-3.0. See [LICENSE](LICENSE).
