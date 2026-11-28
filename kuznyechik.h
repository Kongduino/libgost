/*
 * Kuznyechik block cipher, GOST R 34.12-2015 (RFC 7801).
 *
 * 128-bit block, 256-bit key. Byte order follows the standard's notation:
 * a block or key written as a hex string in the standard maps byte-for-byte
 * onto the arrays used here (byte 0 is the most significant byte).
 *
 * Reentrant: all state lives in kuz_ctx; tables are const (flash on MCUs).
 */
#ifndef KUZNYECHIK_H
#define KUZNYECHIK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KUZ_BLOCK_SIZE 16
#define KUZ_KEY_SIZE   32

typedef struct {
  uint8_t rk[10][KUZ_BLOCK_SIZE]; /* round keys K_1..K_10 */
} kuz_ctx;

/* Expand a 32-byte key into round keys. */
void kuz_set_key(kuz_ctx *ctx, const uint8_t key[KUZ_KEY_SIZE]);

/* Encrypt / decrypt one 16-byte block. in and out may alias. */
void kuz_encrypt_block(const kuz_ctx *ctx, const uint8_t in[KUZ_BLOCK_SIZE],
                       uint8_t out[KUZ_BLOCK_SIZE]);
void kuz_decrypt_block(const kuz_ctx *ctx, const uint8_t in[KUZ_BLOCK_SIZE],
                       uint8_t out[KUZ_BLOCK_SIZE]);

/* Wipe key material from the context. */
void kuz_clear(kuz_ctx *ctx);

/* Overwrite memory in a way the compiler will not optimise away. */
void gost_memzero(void *p, unsigned long n);

#ifdef __cplusplus
}
#endif

#endif /* KUZNYECHIK_H */
