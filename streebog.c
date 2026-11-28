/*
 * Streebog, GOST R 34.11-2012, with HMAC and KDF (R 50.1.113-2016).
 *
 * Portable C99, endian-independent (words are loaded/stored bytewise).
 * Control flow does not depend on secret data; table lookups are indexed by
 * secret data in the default build (see kuznyechik.c for the same caveat).
 */
#include "streebog.h"
#include "kuznyechik.h" /* gost_memzero */
#include "streebog_tables.h"

#include <string.h>

static uint64_t load64_le(const uint8_t *p) {
  uint64_t v = 0;
  int i;
  for (i = 7; i >= 0; i--)
    v = (v << 8) | p[i];
  return v;
}

static void store64_le(uint8_t *p, uint64_t v) {
  int i;
  for (i = 0; i < 8; i++) {
    p[i] = (uint8_t)v;
    v >>= 8;
  }
}

/* out = LPS(a ^ b). out may alias a or b. */
static void lpsx(uint64_t out[8], const uint64_t a[8], const uint64_t b[8]) {
  uint64_t r[8], t[8];
  int i, k;
  for (k = 0; k < 8; k++)
    r[k] = a[k] ^ b[k];
#ifdef STREEBOG_SMALL
  for (i = 0; i < 8; i++) {
    /* S and P: output word i gathers byte i of every input word k. */
    uint64_t w = 0, acc = 0;
    int j;
    for (k = 0; k < 8; k++)
      w |= (uint64_t)streebog_pi[(r[k] >> (8 * i)) & 0xff] << (8 * k);
    /* L: branch-free multiplication by matrix A. */
    for (j = 0; j < 64; j++)
      acc ^= streebog_A[63 - j] & (0 - ((w >> j) & 1));
    t[i] = acc;
  }
#else
  for (i = 0; i < 8; i++) {
    uint64_t acc = 0;
    for (k = 0; k < 8; k++)
      acc ^= streebog_Ax[k][(r[k] >> (8 * i)) & 0xff];
    t[i] = acc;
  }
#endif
  memcpy(out, t, sizeof t);
  gost_memzero(r, sizeof r);
  gost_memzero(t, sizeof t);
}

/* h = E(LPS(h ^ N), m) ^ h ^ m */
static void g_n(uint64_t h[8], const uint64_t N[8], const uint64_t m[8]) {
  uint64_t K[8], s[8];
  int i;
  lpsx(K, h, N);
  lpsx(s, K, m);
  for (i = 0; i < 11; i++) {
    lpsx(K, K, streebog_C[i]);
    lpsx(s, K, s);
  }
  lpsx(K, K, streebog_C[11]);
  for (i = 0; i < 8; i++)
    h[i] ^= s[i] ^ K[i] ^ m[i];
  gost_memzero(K, sizeof K);
  gost_memzero(s, sizeof s);
}

/* x = (x + y) mod 2^512 */
static void add512(uint64_t x[8], const uint64_t y[8]) {
  uint64_t carry = 0;
  int i;
  for (i = 0; i < 8; i++) {
    uint64_t s = x[i] + y[i];
    uint64_t c1 = s < x[i];
    uint64_t r = s + carry;
    uint64_t c2 = r < s;
    x[i] = r;
    carry = c1 | c2;
  }
}

static void add512_small(uint64_t x[8], uint64_t v) {
  uint64_t y[8] = {0};
  y[0] = v;
  add512(x, y);
}

static void process_block(streebog_ctx *ctx, const uint8_t *block) {
  uint64_t m[8];
  int i;
  for (i = 0; i < 8; i++)
    m[i] = load64_le(block + 8 * i);
  g_n(ctx->h, ctx->N, m);
  add512_small(ctx->N, 512);
  add512(ctx->Sigma, m);
  gost_memzero(m, sizeof m);
}

int streebog_init(streebog_ctx *ctx, unsigned out_len) {
  if (out_len != STREEBOG256_SIZE && out_len != STREEBOG512_SIZE)
    return -1;
  memset(ctx, 0, sizeof *ctx);
  /* IV: 0^512 for the 512-bit hash, (00000001)^64 for the 256-bit hash. */
  if (out_len == STREEBOG256_SIZE)
    memset(ctx->h, 0x01, sizeof ctx->h);
  ctx->out_len = out_len;
  return 0;
}

void streebog_update(streebog_ctx *ctx, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  if (ctx->buf_len) {
    size_t n = STREEBOG_BLOCK_SIZE - ctx->buf_len;
    if (n > len)
      n = len;
    memcpy(ctx->buf + ctx->buf_len, p, n);
    ctx->buf_len += n;
    p += n;
    len -= n;
    if (ctx->buf_len < STREEBOG_BLOCK_SIZE)
      return;
    process_block(ctx, ctx->buf);
    ctx->buf_len = 0;
  }
  while (len >= STREEBOG_BLOCK_SIZE) {
    process_block(ctx, p);
    p += STREEBOG_BLOCK_SIZE;
    len -= STREEBOG_BLOCK_SIZE;
  }
  memcpy(ctx->buf, p, len);
  ctx->buf_len = len;
}

void streebog_final(streebog_ctx *ctx, uint8_t *out) {
  static const uint64_t zero[8] = {0};
  uint64_t m[8];
  uint8_t tmp[64];
  int i;

  /* Pad the remainder (0..63 bytes): M || 0x01 || 0...0 */
  memset(ctx->buf + ctx->buf_len, 0, STREEBOG_BLOCK_SIZE - ctx->buf_len);
  ctx->buf[ctx->buf_len] = 0x01;
  for (i = 0; i < 8; i++)
    m[i] = load64_le(ctx->buf + 8 * i);
  g_n(ctx->h, ctx->N, m);
  add512_small(ctx->N, (uint64_t)ctx->buf_len * 8);
  add512(ctx->Sigma, m);
  g_n(ctx->h, zero, ctx->N);
  g_n(ctx->h, zero, ctx->Sigma);

  for (i = 0; i < 8; i++)
    store64_le(tmp + 8 * i, ctx->h[i]);
  /* 256-bit result is MSB_256(h): the upper half in byte-array order. */
  memcpy(out, tmp + (64 - ctx->out_len), ctx->out_len);

  gost_memzero(m, sizeof m);
  gost_memzero(tmp, sizeof tmp);
  gost_memzero(ctx, sizeof *ctx);
}

void streebog256(const void *data, size_t len, uint8_t out[STREEBOG256_SIZE]) {
  streebog_ctx c;
  streebog_init(&c, STREEBOG256_SIZE);
  streebog_update(&c, data, len);
  streebog_final(&c, out);
}

void streebog512(const void *data, size_t len, uint8_t out[STREEBOG512_SIZE]) {
  streebog_ctx c;
  streebog_init(&c, STREEBOG512_SIZE);
  streebog_update(&c, data, len);
  streebog_final(&c, out);
}

/* ---------------------------------------------------------------- HMAC -- */

int hmac_streebog_init(hmac_streebog_ctx *ctx, unsigned out_len,
                       const uint8_t *key, size_t key_len) {
  uint8_t k[STREEBOG_BLOCK_SIZE], pad[STREEBOG_BLOCK_SIZE];
  int i;

  if (out_len != STREEBOG256_SIZE && out_len != STREEBOG512_SIZE)
    return -1;
  memset(k, 0, sizeof k);
  if (key_len > STREEBOG_BLOCK_SIZE) {
    /* RFC 2104: long keys are hashed with the same function. */
    streebog_ctx c;
    streebog_init(&c, out_len);
    streebog_update(&c, key, key_len);
    streebog_final(&c, k);
  } else if (key_len) {
    memcpy(k, key, key_len);
  }

  for (i = 0; i < STREEBOG_BLOCK_SIZE; i++)
    pad[i] = k[i] ^ 0x36;
  streebog_init(&ctx->inner, out_len);
  streebog_update(&ctx->inner, pad, sizeof pad);

  for (i = 0; i < STREEBOG_BLOCK_SIZE; i++)
    pad[i] = k[i] ^ 0x5c;
  streebog_init(&ctx->outer, out_len);
  streebog_update(&ctx->outer, pad, sizeof pad);

  gost_memzero(k, sizeof k);
  gost_memzero(pad, sizeof pad);
  return 0;
}

void hmac_streebog_update(hmac_streebog_ctx *ctx, const void *data, size_t len) {
  streebog_update(&ctx->inner, data, len);
}

void hmac_streebog_final(hmac_streebog_ctx *ctx, uint8_t *out) {
  uint8_t ih[STREEBOG512_SIZE];
  unsigned n = ctx->inner.out_len;
  streebog_final(&ctx->inner, ih);
  streebog_update(&ctx->outer, ih, n);
  streebog_final(&ctx->outer, out);
  gost_memzero(ih, sizeof ih);
}

void hmac_streebog256(const uint8_t *key, size_t key_len, const void *data,
                      size_t len, uint8_t out[STREEBOG256_SIZE]) {
  hmac_streebog_ctx c;
  hmac_streebog_init(&c, STREEBOG256_SIZE, key, key_len);
  hmac_streebog_update(&c, data, len);
  hmac_streebog_final(&c, out);
}

void hmac_streebog512(const uint8_t *key, size_t key_len, const void *data,
                      size_t len, uint8_t out[STREEBOG512_SIZE]) {
  hmac_streebog_ctx c;
  hmac_streebog_init(&c, STREEBOG512_SIZE, key, key_len);
  hmac_streebog_update(&c, data, len);
  hmac_streebog_final(&c, out);
}

/* ----------------------------------------------------------------- KDF -- */

void kdf_gostr3411_2012_256(const uint8_t key[32], const uint8_t *label,
                            size_t label_len, const uint8_t *seed,
                            size_t seed_len, uint8_t out[32]) {
  static const uint8_t one = 0x01, zero = 0x00, L256[2] = {0x01, 0x00};
  hmac_streebog_ctx c;
  hmac_streebog_init(&c, STREEBOG256_SIZE, key, 32);
  hmac_streebog_update(&c, &one, 1);
  hmac_streebog_update(&c, label, label_len);
  hmac_streebog_update(&c, &zero, 1);
  hmac_streebog_update(&c, seed, seed_len);
  hmac_streebog_update(&c, L256, 2);
  hmac_streebog_final(&c, out);
}
