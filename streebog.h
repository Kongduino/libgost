/*
 * Streebog hash function, GOST R 34.11-2012 (RFC 6986), 256- and 512-bit,
 * plus HMAC_GOSTR3411_2012_{256,512} and KDF_GOSTR3411_2012_256
 * (R 50.1.113-2016, RFC 7836).
 *
 * Byte-array convention: input and output are byte strings as used by
 * protocols and other implementations (gost-engine, OpenSSL, Linux). The
 * values printed in the standard itself are the byte-reverse of these.
 *
 * Build options:
 *   default          16 KB lookup table (const, flash), fastest
 *   -DSTREEBOG_SMALL ~0.8 KB of tables, computes the linear layer bitwise
 *
 * Options can also be set in an optional "gost_config.h" on the include
 * path, for build systems where per-file defines are awkward.
 */
#ifndef STREEBOG_H
#define STREEBOG_H

#if defined(__has_include)
#  if __has_include("gost_config.h")
#    include "gost_config.h"
#  endif
#endif

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STREEBOG_BLOCK_SIZE 64
#define STREEBOG256_SIZE    32
#define STREEBOG512_SIZE    64

typedef struct {
  uint64_t h[8];     /* chaining value */
  uint64_t N[8];     /* number of bits processed, mod 2^512 */
  uint64_t Sigma[8]; /* sum of message blocks, mod 2^512 */
  uint8_t buf[STREEBOG_BLOCK_SIZE];
  size_t buf_len;
  unsigned out_len;  /* 32 or 64 */
} streebog_ctx;

/* out_len: STREEBOG256_SIZE or STREEBOG512_SIZE. Returns 0, or -1 if invalid. */
int streebog_init(streebog_ctx *ctx, unsigned out_len);
void streebog_update(streebog_ctx *ctx, const void *data, size_t len);
/* Writes out_len bytes and wipes the context. */
void streebog_final(streebog_ctx *ctx, uint8_t *out);

void streebog256(const void *data, size_t len, uint8_t out[STREEBOG256_SIZE]);
void streebog512(const void *data, size_t len, uint8_t out[STREEBOG512_SIZE]);

/* HMAC (RFC 2104) with Streebog, block size 64 bytes. */
typedef struct {
  streebog_ctx inner, outer;
} hmac_streebog_ctx;

int hmac_streebog_init(hmac_streebog_ctx *ctx, unsigned out_len,
                       const uint8_t *key, size_t key_len);
void hmac_streebog_update(hmac_streebog_ctx *ctx, const void *data, size_t len);
void hmac_streebog_final(hmac_streebog_ctx *ctx, uint8_t *out);

void hmac_streebog256(const uint8_t *key, size_t key_len, const void *data,
                      size_t len, uint8_t out[STREEBOG256_SIZE]);
void hmac_streebog512(const uint8_t *key, size_t key_len, const void *data,
                      size_t len, uint8_t out[STREEBOG512_SIZE]);

/*
 * KDF_GOSTR3411_2012_256 (R 50.1.113-2016, 4.4; RFC 7836, 4.4):
 *   out = HMAC256(K, 0x01 || label || 0x00 || seed || 0x01 || 0x00)
 */
void kdf_gostr3411_2012_256(const uint8_t key[32], const uint8_t *label,
                            size_t label_len, const uint8_t *seed,
                            size_t seed_len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* STREEBOG_H */
