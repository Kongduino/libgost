/*
 * libgost -- public API of the GOST cryptography library.
 *
 *   Kuznyechik block cipher ........ GOST R 34.12-2015
 *   CTR mode, MAC (OMAC/CMAC) ...... GOST R 34.13-2015
 *   MGM authenticated encryption ... R 1323565.1.026-2019, RFC 9058
 *   Streebog-256/512 hash .......... GOST R 34.11-2012, RFC 6986
 *   HMAC, KDF ...................... R 50.1.113-2016, RFC 7836
 *   Signatures (256-bit curves) .... GOST R 34.10-2012, RFC 7091
 *   VKO key agreement .............. R 50.1.113-2016, RFC 7836
 *
 * This is the only header a program linking libgost needs. It is designed
 * to be easy to call through a foreign-function interface (Xojo Declare,
 * Python ctypes, Swift, C#):
 *
 *   - Every function returns int32_t: GOST_OK (0) or a negative GOST_ERR_*.
 *   - Data is passed as (pointer, length) pairs of bytes. The caller owns
 *     all buffers and allocates outputs at the documented sizes.
 *   - Lengths are size_t (Xojo: UInteger, ctypes: c_size_t).
 *   - A NULL pointer is accepted wherever the matching length is 0.
 *   - No structs are passed by value; the only state that lives across
 *     calls is the opaque handle of the incremental hash.
 *   - All functions are thread-safe (no global mutable state).
 *   - Keys and other secrets that pass through the library are wiped from
 *     its internal memory before returning; wiping the caller's buffers is
 *     the caller's job.
 *
 * Byte conventions (identical to gost-engine / OpenSSL, RFC 4491, RFC 7836):
 *   - Kuznyechik keys, blocks, IVs, nonces: as written in the standards.
 *   - Streebog digests: byte strings as produced by other implementations.
 *   - GOST R 34.10: private key = 32-byte little-endian integer; public key
 *     = 64 bytes, X || Y, each little-endian; signature = 64 bytes, S || R,
 *     each big-endian; the digest is read as a little-endian integer.
 *
 * Copyright (C) 2026. Licensed under the GNU General Public License v3.0.
 */
#ifndef GOST_API_H
#define GOST_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  define GOST_API __declspec(dllexport)
#else
#  define GOST_API __attribute__((visibility("default")))
#endif

/* ================================================================ basics */

#define GOST_API_VERSION 0x010000 /* 1.0.0 = major << 16 | minor << 8 | patch */

/* Result codes */
#define GOST_OK               0
#define GOST_ERR_PARAM      (-1) /* bad argument: NULL buffer, bad length, bad curve id */
#define GOST_ERR_AUTH       (-2) /* MGM tag or signature did not verify */
#define GOST_ERR_KEY        (-3) /* private key out of range or public key not on the curve */
#define GOST_ERR_RNG        (-4) /* the system random number generator failed */
#define GOST_ERR_NOMEM      (-5) /* memory allocation failed */
#define GOST_ERR_SELFTEST   (-6) /* a known-answer self-test failed */

/* Sizes in bytes */
#define GOST_KUZ_KEY_SIZE     32
#define GOST_KUZ_BLOCK_SIZE   16
#define GOST_CTR_IV_SIZE       8
#define GOST_MGM_NONCE_SIZE   16
#define GOST_MGM_TAG_MIN       4
#define GOST_MGM_TAG_MAX      16
#define GOST_HASH256_SIZE     32
#define GOST_HASH512_SIZE     64
#define GOST_PRIV_SIZE        32
#define GOST_PUB_SIZE         64
#define GOST_SIG_SIZE         64
#define GOST_KEK_SIZE         32

/* Curve identifiers for the GOST R 34.10 functions */
#define GOST_CURVE_PARAMSET_B  1 /* id-tc26-gost-3410-12-256-paramSetB (= CryptoPro-A). Use this. */
#define GOST_CURVE_TEST        2 /* the standard's test curve: known-answer tests only */

/* Returns GOST_API_VERSION. */
GOST_API int32_t gost_version(void);

/* Returns a static, human-readable string such as "libgost 1.0.0". Never NULL. */
GOST_API const char *gost_version_string(void);

/* Returns a static English description of a result code. Never NULL. */
GOST_API const char *gost_error_string(int32_t code);

/*
 * Runs built-in known-answer tests of every algorithm against vectors from
 * the standards (takes a few milliseconds). Returns GOST_OK or
 * GOST_ERR_SELFTEST. A good first call to check that the library loaded
 * and works on this machine.
 */
GOST_API int32_t gost_selftest(void);

/*
 * Fills buf with len bytes from the operating system's cryptographic random
 * number generator (arc4random_buf on macOS, getrandom on Linux,
 * BCryptGenRandom on Windows). Use it for keys, IVs and nonces.
 */
GOST_API int32_t gost_random(uint8_t *buf, size_t len);

/* ====================================================== Kuznyechik block */

/*
 * Encrypts or decrypts a single 16-byte block with a 32-byte key (raw block
 * cipher; for messages use gost_mgm_* or gost_ctr). in and out may be the
 * same buffer.
 */
GOST_API int32_t gost_kuz_encrypt_block(const uint8_t key[32], const uint8_t in[16],
                                        uint8_t out[16]);
GOST_API int32_t gost_kuz_decrypt_block(const uint8_t key[32], const uint8_t in[16],
                                        uint8_t out[16]);

/* ================================================== GOST R 34.13 modes */

/*
 * CTR mode (GOST R 34.13-2015, 5.2). Encrypts or decrypts len bytes; the
 * same call does both. iv is 8 bytes and must never repeat under one key.
 * Output length equals input length; in and out may be the same buffer.
 * Provides confidentiality only -- combine with gost_mac, or use MGM.
 */
GOST_API int32_t gost_ctr(const uint8_t key[32], const uint8_t iv[8], const uint8_t *in,
                          uint8_t *out, size_t len);

/*
 * MAC (OMAC1/CMAC, GOST R 34.13-2015, 5.6). Writes mac_len bytes (1..16).
 * GOST R 34.13 examples use mac_len = 8.
 */
GOST_API int32_t gost_mac(const uint8_t key[32], const uint8_t *msg, size_t len,
                          uint8_t *mac, size_t mac_len);

/* =========================================== MGM authenticated encryption */

/*
 * MGM encryption (RFC 9058). Encrypts len bytes of plaintext into ct (same
 * length) and writes a tag_len-byte tag (4..16; 16 recommended, 8 is common
 * on constrained links). aad is authenticated but not encrypted and may be
 * empty. pt and ct may be the same buffer.
 *
 * nonce: 16 bytes, unique per message under one key, and its first byte
 * must be < 0x80 (the most significant bit is reserved). Otherwise
 * GOST_ERR_PARAM.
 */
GOST_API int32_t gost_mgm_encrypt(const uint8_t key[32], const uint8_t nonce[16],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *pt, size_t len,
                                  uint8_t *ct, uint8_t *tag, size_t tag_len);

/*
 * MGM decryption. Verifies the tag first; returns GOST_ERR_AUTH (and does
 * not touch pt) if the ciphertext, aad, nonce, key or tag is wrong.
 */
GOST_API int32_t gost_mgm_decrypt(const uint8_t key[32], const uint8_t nonce[16],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ct, size_t len,
                                  const uint8_t *tag, size_t tag_len, uint8_t *pt);

/* ============================================================== Streebog */

/* One-shot hashes. out is 32 or 64 bytes. */
GOST_API int32_t gost_streebog256(const uint8_t *data, size_t len, uint8_t out[32]);
GOST_API int32_t gost_streebog512(const uint8_t *data, size_t len, uint8_t out[64]);

/*
 * Incremental hashing for data that arrives in pieces (files, streams):
 *
 *   void *h = gost_streebog_new(256);       // or 512; NULL on bad size / no memory
 *   gost_streebog_update(h, part1, n1);     // any number of times
 *   gost_streebog_final(h, out);            // writes 32 or 64 bytes, frees h
 *
 * After gost_streebog_final the handle is invalid. To abandon a hash
 * without finishing it, call gost_streebog_free(h). Passing NULL to
 * gost_streebog_free is allowed.
 */
GOST_API void *gost_streebog_new(int32_t bits);
GOST_API int32_t gost_streebog_update(void *handle, const uint8_t *data, size_t len);
GOST_API int32_t gost_streebog_final(void *handle, uint8_t *out);
GOST_API void gost_streebog_free(void *handle);

/* ========================================================== HMAC and KDF */

/* HMAC_GOSTR3411_2012_256 / _512 (RFC 7836 4.1). Any key length. */
GOST_API int32_t gost_hmac256(const uint8_t *key, size_t key_len, const uint8_t *data,
                              size_t len, uint8_t out[32]);
GOST_API int32_t gost_hmac512(const uint8_t *key, size_t key_len, const uint8_t *data,
                              size_t len, uint8_t out[64]);

/*
 * KDF_GOSTR3411_2012_256 (RFC 7836 4.5): derives a 32-byte key from a
 * 32-byte key, a label and a seed:
 *   out = HMAC256(key, 0x01 || label || 0x00 || seed || 0x01 || 0x00)
 * Typical use: turn a VKO result or a shared secret into separate keys for
 * different purposes by varying the label.
 */
GOST_API int32_t gost_kdf256(const uint8_t key[32], const uint8_t *label, size_t label_len,
                             const uint8_t *seed, size_t seed_len, uint8_t out[32]);

/* ================================================= GOST R 34.10 and VKO */

/*
 * Generates a key pair with the system RNG: priv (32 bytes, keep secret)
 * and pub (64 bytes, X || Y).
 */
GOST_API int32_t gost_keygen(int32_t curve, uint8_t priv[32], uint8_t pub[64]);

/* Computes the public key of a private key. GOST_ERR_KEY if priv is not in [1, q-1]. */
GOST_API int32_t gost_public_key(int32_t curve, const uint8_t priv[32], uint8_t pub[64]);

/* Returns GOST_OK if pub is a valid point on the curve, GOST_ERR_KEY otherwise. */
GOST_API int32_t gost_check_public_key(int32_t curve, const uint8_t pub[64]);

/*
 * Signs a 32-byte digest (normally gost_streebog256 of the message) with
 * a fresh random k from the system RNG. Writes a 64-byte signature S || R.
 * Every call gives a different, equally valid signature.
 */
GOST_API int32_t gost_sign(int32_t curve, const uint8_t priv[32], const uint8_t digest[32],
                           uint8_t sig[64]);

/*
 * Convenience: hashes msg with Streebog-256, then signs the digest.
 */
GOST_API int32_t gost_sign_message(int32_t curve, const uint8_t priv[32], const uint8_t *msg,
                                   size_t len, uint8_t sig[64]);

/*
 * Verifies a signature over a 32-byte digest. Returns GOST_OK if valid,
 * GOST_ERR_AUTH if not, GOST_ERR_KEY if pub is not a valid public key.
 */
GOST_API int32_t gost_verify(int32_t curve, const uint8_t pub[64], const uint8_t digest[32],
                             const uint8_t sig[64]);

/* Convenience: hashes msg with Streebog-256, then verifies. */
GOST_API int32_t gost_verify_message(int32_t curve, const uint8_t pub[64], const uint8_t *msg,
                                     size_t len, const uint8_t sig[64]);

/*
 * VKO_GOSTR3410_2012_256 key agreement (RFC 7836 4.3). Combines one party's
 * private key with the other party's public key and a UKM (user keying
 * material: 1..32 bytes, little-endian, not all zero; typically 8 or 16
 * random bytes sent along with the message). Both parties get the same
 * 32-byte key encryption key (KEK). Feed it to gost_kdf256 to derive the
 * actual session keys.
 */
GOST_API int32_t gost_vko256(int32_t curve, const uint8_t priv[32], const uint8_t peer_pub[64],
                             const uint8_t *ukm, size_t ukm_len, uint8_t kek[32]);

#ifdef __cplusplus
}
#endif

#endif /* GOST_API_H */
