/*
 * Kuznyechik block cipher, GOST R 34.12-2015.
 *
 * Compact implementation for microcontrollers: about 2.8 KB of const tables.
 * The linear layer L is applied as a 16x16 matrix over GF(2^8) using
 * exp/log tables (the 16 iterations of R are folded into the matrix by
 * tools/gen_tables.c).
 *
 * Control flow does not depend on secret data. Table lookups are indexed
 * by secret data, so this code is not constant-time with respect to cache
 * timing. On cacheless MCUs
 * (Cortex-M0/M4 without data cache) this is generally not exploitable; on
 * application processors it may be.
 */
#include "kuznyechik.h"
#include "kuznyechik_tables.h"

#include <string.h>

void gost_memzero(void *p, unsigned long n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

/* out = M * in, M given as column-major log table. out must not alias in. */
static void mat_apply(const uint8_t *mlog, const uint8_t *in, uint8_t *out) {
  int i, j;
  memset(out, 0, 16);
  for (i = 0; i < 16; i++) {
    /* Branch-free: log(0) indexes a zero region of kuz_exp. */
    const unsigned lx = kuz_log[in[i]];
    const uint8_t *col = mlog + i * 16;
    for (j = 0; j < 16; j++)
      out[j] ^= kuz_exp[col[j] + lx];
  }
}

/* x = L(S(x ^ k)) */
static void lsx(uint8_t *x, const uint8_t *k) {
  uint8_t t[16];
  int i;
  for (i = 0; i < 16; i++)
    t[i] = kuz_pi[x[i] ^ k[i]];
  mat_apply(kuz_L_log_flat, t, x);
}

void kuz_set_key(kuz_ctx *ctx, const uint8_t key[KUZ_KEY_SIZE]) {
  uint8_t a1[16], a0[16], t[16];
  int i, j;

  memcpy(a1, key, 16);
  memcpy(a0, key + 16, 16);
  memcpy(ctx->rk[0], a1, 16);
  memcpy(ctx->rk[1], a0, 16);

  for (i = 0; i < 4; i++) {
    for (j = 0; j < 8; j++) {
      /* F[C](a1, a0) = (LSX[C](a1) ^ a0, a1) */
      int k;
      memcpy(t, a1, 16);
      lsx(t, kuz_C_flat + (8 * i + j) * 16);
      for (k = 0; k < 16; k++)
        t[k] ^= a0[k];
      memcpy(a0, a1, 16);
      memcpy(a1, t, 16);
    }
    memcpy(ctx->rk[2 * i + 2], a1, 16);
    memcpy(ctx->rk[2 * i + 3], a0, 16);
  }

  gost_memzero(a1, sizeof a1);
  gost_memzero(a0, sizeof a0);
  gost_memzero(t, sizeof t);
}

void kuz_encrypt_block(const kuz_ctx *ctx, const uint8_t in[KUZ_BLOCK_SIZE],
                       uint8_t out[KUZ_BLOCK_SIZE]) {
  uint8_t x[16];
  int i;
  memcpy(x, in, 16);
  for (i = 0; i < 9; i++)
    lsx(x, ctx->rk[i]);
  for (i = 0; i < 16; i++)
    out[i] = x[i] ^ ctx->rk[9][i];
  gost_memzero(x, sizeof x);
}

void kuz_decrypt_block(const kuz_ctx *ctx, const uint8_t in[KUZ_BLOCK_SIZE],
                       uint8_t out[KUZ_BLOCK_SIZE]) {
  uint8_t x[16], t[16];
  int i, r;
  for (i = 0; i < 16; i++)
    x[i] = in[i] ^ ctx->rk[9][i];
  for (r = 8; r >= 0; r--) {
    mat_apply(kuz_Linv_log_flat, x, t);
    for (i = 0; i < 16; i++)
      x[i] = kuz_pi_inv[t[i]] ^ ctx->rk[r][i];
  }
  memcpy(out, x, 16);
  gost_memzero(x, sizeof x);
  gost_memzero(t, sizeof t);
}

void kuz_clear(kuz_ctx *ctx) {
  gost_memzero(ctx, sizeof *ctx);
}
