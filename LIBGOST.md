# libgost API reference

`libgost` is a shared library (`libgost.dylib` on macOS, `libgost.so` on Linux)
that provides the Russian GOST cryptographic standards through a small C API
designed for use from other languages (Xojo, Python ctypes, Swift, C#).

| Algorithm | Standard |
|---|---|
| Kuznyechik block cipher | GOST R 34.12-2015 (RFC 7801) |
| CTR mode, MAC (OMAC/CMAC) | GOST R 34.13-2015 |
| MGM authenticated encryption | R 1323565.1.026-2019 (RFC 9058) |
| Streebog-256/512 hash | GOST R 34.11-2012 (RFC 6986) |
| HMAC, KDF | R 50.1.113-2016 (RFC 7836) |
| Digital signatures, 256-bit | GOST R 34.10-2012 (RFC 7091) |
| VKO key agreement | R 50.1.113-2016 (RFC 7836) |

The complete declarations, with per-function documentation, are in
[`gost_api.h`](gost_api.h). This page is an overview.

## Building

```
make lib        # libgost.dylib (universal arm64 + x86_64) or libgost.so
make test       # all known-answer tests, including test_api against the library
```

Only the 28 `gost_*` functions are exported; everything else is hidden. On
macOS the library's install name is `@rpath/libgost.dylib` and it is ad-hoc
signed by the linker, which is enough to load it on Apple Silicon during
development. Sign it with your Developer ID (or let your app's signing step
do it) when you distribute.

## Calling conventions

- **Return value:** every function except the version/error-string helpers and
  `gost_streebog_new` returns `int32_t`: `GOST_OK` (0) or a negative error.
- **Buffers:** data is passed as a pointer plus a `size_t` length. The caller
  allocates every output buffer at the size given below. A `NULL` pointer is
  allowed whenever its length is 0.
- **Threads:** all functions are thread-safe; there is no global state.
- **Secrets:** internal copies of keys are wiped before returning. Wiping the
  caller's own buffers is the caller's responsibility.

### Result codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `GOST_OK` | success |
| -1 | `GOST_ERR_PARAM` | invalid argument (NULL buffer, bad length, bad curve id, MGM nonce with top bit set) |
| -2 | `GOST_ERR_AUTH` | MGM tag or signature did not verify |
| -3 | `GOST_ERR_KEY` | private key out of range, or public key not on the curve |
| -4 | `GOST_ERR_RNG` | the system random number generator failed |
| -5 | `GOST_ERR_NOMEM` | memory allocation failed |
| -6 | `GOST_ERR_SELFTEST` | a built-in known-answer test failed |

`gost_error_string(code)` returns an English description.

### Sizes (bytes)

| Item | Size |
|---|---|
| Kuznyechik key / block | 32 / 16 |
| CTR IV | 8 |
| MGM nonce / tag | 16 / 4..16 |
| Streebog-256 / -512 digest | 32 / 64 |
| Private key / public key / signature | 32 / 64 / 64 |
| VKO result (KEK), KDF output | 32 |

### Byte order

Byte order is the same as gost-engine/OpenSSL and the RFCs, so data
interoperates with other GOST implementations:

- Kuznyechik keys, blocks, IVs and nonces are byte strings exactly as printed
  in the standards.
- Streebog digests are byte strings as produced by other implementations.
  (The standard itself prints them byte-reversed.)
- GOST R 34.10: private key = little-endian integer; public key = X || Y,
  each little-endian; signature = S || R, each big-endian; the digest is
  read as a little-endian integer; the UKM is a little-endian integer.

## Functions

### Basics
| Function | Purpose |
|---|---|
| `gost_version()` | `GOST_API_VERSION` (0x010000 = 1.0.0) |
| `gost_version_string()` | `"libgost 1.0.0"` |
| `gost_error_string(code)` | description of a result code |
| `gost_selftest()` | runs known-answer tests of every algorithm (a few ms) |
| `gost_random(buf, len)` | OS cryptographic RNG (arc4random_buf / getrandom / BCryptGenRandom) |

### Symmetric encryption
| Function | Purpose |
|---|---|
| `gost_kuz_encrypt_block(key, in, out)` / `gost_kuz_decrypt_block` | raw single-block cipher |
| `gost_ctr(key, iv, in, out, len)` | CTR mode; the same call encrypts and decrypts; no integrity |
| `gost_mac(key, msg, len, mac, mac_len)` | OMAC/CMAC, 1..16 bytes |
| `gost_mgm_encrypt(key, nonce, aad, aad_len, pt, len, ct, tag, tag_len)` | authenticated encryption |
| `gost_mgm_decrypt(key, nonce, aad, aad_len, ct, len, tag, tag_len, pt)` | checks the tag before writing any plaintext; `GOST_ERR_AUTH` on any tampering |

The MGM nonce must be unique per message under a key, and its first byte must
be below 0x80.

### Hashing, HMAC, KDF
| Function | Purpose |
|---|---|
| `gost_streebog256(data, len, out)` / `gost_streebog512` | one-shot hash |
| `gost_streebog_new(bits)` → handle; `gost_streebog_update(h, data, len)`; `gost_streebog_final(h, out)` | incremental hash; `final` frees the handle |
| `gost_streebog_free(h)` | abandon an unfinished hash (NULL allowed) |
| `gost_hmac256(key, key_len, data, len, out)` / `gost_hmac512` | HMAC_GOSTR3411_2012 |
| `gost_kdf256(key, label, label_len, seed, seed_len, out)` | KDF_GOSTR3411_2012_256 |

### Signatures and key agreement
`curve` is `GOST_CURVE_PARAMSET_B` (1). `GOST_CURVE_TEST` (2) is the standard's
test curve and is meant only for known-answer tests.

| Function | Purpose |
|---|---|
| `gost_keygen(curve, priv, pub)` | new key pair from the OS RNG |
| `gost_public_key(curve, priv, pub)` | public key from a private key |
| `gost_check_public_key(curve, pub)` | validate a received public key |
| `gost_sign(curve, priv, digest, sig)` | sign a 32-byte digest with a fresh random k |
| `gost_sign_message(curve, priv, msg, len, sig)` | Streebog-256 of the message, then sign |
| `gost_verify(curve, pub, digest, sig)` / `gost_verify_message` | `GOST_OK` or `GOST_ERR_AUTH` |
| `gost_vko256(curve, priv, peer_pub, ukm, ukm_len, kek)` | shared 32-byte key; both sides get the same result |

## Typical protocol: encrypt a message to a peer

```c
/* Sender, holding my_priv and the peer's public key peer_pub */
uint8_t ukm[16], kek[32], key[32], nonce[16], tag[16];
gost_random(ukm, sizeof ukm);                     /* send ukm with the message */
gost_vko256(GOST_CURVE_PARAMSET_B, my_priv, peer_pub, ukm, 16, kek);
gost_kdf256(kek, (const uint8_t *)"msg", 3, ukm, 16, key);
gost_random(nonce, 16); nonce[0] &= 0x7f;        /* send nonce too */
gost_mgm_encrypt(key, nonce, hdr, hdr_len, pt, len, ct, tag, 16);

/* Receiver: the same vko256 / kdf256 with its own private key and the
   sender's public key, then gost_mgm_decrypt; GOST_ERR_AUTH = reject. */
```

## Language bindings

- **Xojo:** [`xojo/GOST.xojo_code`](xojo/GOST.xojo_code), a module wrapping every
  function, with a `RunDemo` method. Setup steps are in [`xojo/README.md`](xojo/README.md).
- **C:** [`test_api.c`](test_api.c) exercises the whole API against the shared library.
