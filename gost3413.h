/*
 * Block cipher modes for Kuznyechik:
 *   - CTR and MAC (OMAC1/CMAC) per GOST R 34.13-2015
 *   - MGM (Multilinear Galois Mode) AEAD per R 1323565.1.026-2019 / RFC 9058
 *
 * Byte order follows the standards' notation (byte 0 = most significant).
 */
#ifndef GOST3413_H
#define GOST3413_H

#include <stddef.h>
#include <stdint.h>

#include "kuznyechik.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GOST3413_CTR_IV_SIZE 8   /* n/2 bits for n = 128 */
#define GOST_MGM_NONCE_SIZE  16  /* 127-bit ICN; MSB of byte 0 must be 0 */
#define GOST_MGM_TAG_MIN     4   /* 32 bits */
#define GOST_MGM_TAG_MAX     16  /* 128 bits */

/*
 * CTR mode (GOST R 34.13-2015, 5.2) with s = n = 128.
 * Counter block starts at IV || 0^64 and is incremented mod 2^128.
 * Encryption and decryption are the same operation. in and out may alias.
 * The counter must not wrap within one key/IV, which limits a single call to
 * 2^64 blocks; that is not reachable in practice.
 */
void gost3413_ctr(const kuz_ctx *ctx, const uint8_t iv[GOST3413_CTR_IV_SIZE],
                  const uint8_t *in, uint8_t *out, size_t len);

/*
 * MAC mode (GOST R 34.13-2015, 5.6), i.e. OMAC1/CMAC.
 * Writes the first mac_len bytes (1..16) of the MAC.
 */
void gost3413_mac(const kuz_ctx *ctx, const uint8_t *msg, size_t len,
                  uint8_t *mac, size_t mac_len);

/*
 * MGM authenticated encryption (RFC 9058).
 * nonce: 16 bytes, most significant bit must be 0.
 * tag_len: 4..16 bytes.
 * pt and ct may alias.
 * Returns 0 on success, -1 on invalid parameters.
 */
int gost3413_mgm_encrypt(const kuz_ctx *ctx, const uint8_t nonce[GOST_MGM_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t len,
                         uint8_t *ct, uint8_t *tag, size_t tag_len);

/*
 * MGM authenticated decryption. The tag is verified before any plaintext is
 * written; on failure pt is left untouched.
 * Returns 0 if authentic, -1 on authentication failure or invalid parameters.
 */
int gost3413_mgm_decrypt(const kuz_ctx *ctx, const uint8_t nonce[GOST_MGM_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t len,
                         const uint8_t *tag, size_t tag_len, uint8_t *pt);

#ifdef __cplusplus
}
#endif

#endif /* GOST3413_H */
