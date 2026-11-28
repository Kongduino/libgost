/*
 * GOST R 34.13-2015 CTR and MAC modes, and MGM (RFC 9058), for Kuznyechik.
 */
#include "gost3413.h"

#include <string.h>

#define BS KUZ_BLOCK_SIZE

static void xor_block(uint8_t *dst, const uint8_t *a, const uint8_t *b, size_t n) {
  size_t i;
  for (i = 0; i < n; i++)
    dst[i] = a[i] ^ b[i];
}

/* Increment the big-endian integer in b[from..to) by 1, wrapping. */
static void incr_be(uint8_t *b, int from, int to) {
  int i;
  for (i = to - 1; i >= from; i--)
    if (++b[i] != 0)
      break;
}

/* ---------------------------------------------------------------- CTR -- */

void gost3413_ctr(const kuz_ctx *ctx, const uint8_t iv[GOST3413_CTR_IV_SIZE],
                  const uint8_t *in, uint8_t *out, size_t len) {
  uint8_t ctr[BS], gamma[BS];
  size_t n;

  memcpy(ctr, iv, GOST3413_CTR_IV_SIZE);
  memset(ctr + GOST3413_CTR_IV_SIZE, 0, BS - GOST3413_CTR_IV_SIZE);

  while (len > 0) {
    kuz_encrypt_block(ctx, ctr, gamma);
    n = len < BS ? len : BS;
    /* Last partial block uses the most significant bytes of the gamma. */
    xor_block(out, in, gamma, n);
    incr_be(ctr, 0, BS);
    in += n;
    out += n;
    len -= n;
  }
  gost_memzero(gamma, sizeof gamma);
}

/* ---------------------------------------------------------------- MAC -- */

/* Left shift by one bit; if the MSB was set, XOR B_128 = 0^120 || 10000111. */
static void omac_dbl(uint8_t *out, const uint8_t *in) {
  uint8_t carry = in[0] >> 7;
  int i;
  for (i = 0; i < BS - 1; i++)
    out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
  out[BS - 1] = (uint8_t)(((unsigned)in[BS - 1] << 1) ^ (0x87u & (0u - carry)));
}

void gost3413_mac(const kuz_ctx *ctx, const uint8_t *msg, size_t len,
                  uint8_t *mac, size_t mac_len) {
  uint8_t r[BS], k1[BS], k2[BS], c[BS], last[BS];
  const uint8_t *key;
  size_t rem;

  memset(r, 0, BS);
  kuz_encrypt_block(ctx, r, r);
  omac_dbl(k1, r);
  omac_dbl(k2, k1);

  memset(c, 0, BS);
  /* All blocks except the last are processed as plain CBC. */
  while (len > BS) {
    xor_block(c, c, msg, BS);
    kuz_encrypt_block(ctx, c, c);
    msg += BS;
    len -= BS;
  }

  rem = len; /* 0..16; 0 only for an empty message */
  memset(last, 0, BS);
  memcpy(last, msg, rem);
  if (rem == BS) {
    key = k1;
  } else {
    last[rem] = 0x80; /* padding procedure 3: 1 || 0...0 */
    key = k2;
  }
  xor_block(c, c, last, BS);
  xor_block(c, c, key, BS);
  kuz_encrypt_block(ctx, c, c);

  if (mac_len > BS)
    mac_len = BS;
  memcpy(mac, c, mac_len); /* MSB_s */

  gost_memzero(r, sizeof r);
  gost_memzero(k1, sizeof k1);
  gost_memzero(k2, sizeof k2);
  gost_memzero(c, sizeof c);
  gost_memzero(last, sizeof last);
}

/* ---------------------------------------------------------------- MGM -- */

typedef struct {
  uint64_t hi, lo;
} u128;

static u128 load128(const uint8_t *b) {
  u128 r = {0, 0};
  int i;
  for (i = 0; i < 8; i++) {
    r.hi = (r.hi << 8) | b[i];
    r.lo = (r.lo << 8) | b[i + 8];
  }
  return r;
}

static void store128(uint8_t *b, u128 v) {
  int i;
  for (i = 7; i >= 0; i--) {
    b[i] = (uint8_t)v.hi;
    b[i + 8] = (uint8_t)v.lo;
    v.hi >>= 8;
    v.lo >>= 8;
  }
}

/*
 * Multiplication in GF(2^128) mod f(w) = w^128 + w^7 + w^2 + w + 1,
 * with the block's most significant bit as the coefficient of w^127
 * (no bit reflection, unlike GCM). Branch-free shift-and-add.
 */
static u128 gf128_mul(u128 x, u128 y) {
  u128 z = {0, 0};
  int i;
  for (i = 0; i < 128; i++) {
    /* Take bits of y from most significant down (Horner's scheme). */
    uint64_t top = z.hi >> 63;
    uint64_t bit = (i < 64 ? (y.hi >> (63 - i)) : (y.lo >> (127 - i))) & 1;
    uint64_t m = 0 - bit;
    /* z = z * w mod f */
    z.hi = (z.hi << 1) | (z.lo >> 63);
    z.lo = (z.lo << 1) ^ (0x87 & (0 - top));
    /* z ^= bit * x */
    z.hi ^= x.hi & m;
    z.lo ^= x.lo & m;
  }
  return z;
}

typedef struct {
  const kuz_ctx *ctx;
  uint8_t z[BS]; /* Z_i counter (incr_l) */
  u128 sum;
} mgm_mac;

/* sum ^= H_i (x) block, H_i = E(Z_i), then Z_{i+1} = incr_l(Z_i). */
static void mgm_absorb(mgm_mac *m, const uint8_t *block) {
  uint8_t h[BS];
  u128 p;
  kuz_encrypt_block(m->ctx, m->z, h);
  p = gf128_mul(load128(h), load128(block));
  m->sum.hi ^= p.hi;
  m->sum.lo ^= p.lo;
  incr_be(m->z, 0, BS / 2);
  gost_memzero(h, sizeof h);
}

static void mgm_absorb_data(mgm_mac *m, const uint8_t *d, size_t len) {
  uint8_t pad[BS];
  while (len >= BS) {
    mgm_absorb(m, d);
    d += BS;
    len -= BS;
  }
  if (len) {
    memset(pad, 0, BS);
    memcpy(pad, d, len);
    mgm_absorb(m, pad);
  }
}

static void mgm_tag(const kuz_ctx *ctx, const uint8_t nonce[BS],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t len, uint8_t full_tag[BS]) {
  mgm_mac m;
  uint8_t lens[BS];
  uint64_t abits = (uint64_t)aad_len * 8, cbits = (uint64_t)len * 8;
  int i;

  m.ctx = ctx;
  m.sum.hi = m.sum.lo = 0;
  memcpy(m.z, nonce, BS);
  m.z[0] |= 0x80; /* Z_1 = E(1 || ICN) */
  kuz_encrypt_block(ctx, m.z, m.z);

  mgm_absorb_data(&m, aad, aad_len);
  mgm_absorb_data(&m, ct, len);

  for (i = 7; i >= 0; i--) {
    lens[i] = (uint8_t)abits;
    lens[i + 8] = (uint8_t)cbits;
    abits >>= 8;
    cbits >>= 8;
  }
  mgm_absorb(&m, lens);

  store128(full_tag, m.sum);
  kuz_encrypt_block(ctx, full_tag, full_tag);
  gost_memzero(&m, sizeof m);
}

/* C_i = P_i ^ E(Y_i), Y_1 = E(0 || ICN), Y_{i+1} = incr_r(Y_i). */
static void mgm_crypt(const kuz_ctx *ctx, const uint8_t nonce[BS],
                      const uint8_t *in, uint8_t *out, size_t len) {
  uint8_t y[BS], g[BS];
  size_t n;
  memcpy(y, nonce, BS);
  y[0] &= 0x7f;
  kuz_encrypt_block(ctx, y, y);
  while (len > 0) {
    kuz_encrypt_block(ctx, y, g);
    n = len < BS ? len : BS;
    xor_block(out, in, g, n);
    incr_be(y, BS / 2, BS);
    in += n;
    out += n;
    len -= n;
  }
  gost_memzero(y, sizeof y);
  gost_memzero(g, sizeof g);
}

static int mgm_params_ok(const uint8_t *nonce, size_t len, size_t aad_len,
                         size_t tag_len) {
  if (nonce[0] & 0x80)
    return 0;
  if (tag_len < GOST_MGM_TAG_MIN || tag_len > GOST_MGM_TAG_MAX)
    return 0;
  /* |A| + |P| must stay below 2^(n/2) bits; enforce what size_t can express. */
  if (len > ((size_t)-1) / 8 || aad_len > ((size_t)-1) / 8)
    return 0;
  return 1;
}

int gost3413_mgm_encrypt(const kuz_ctx *ctx, const uint8_t nonce[GOST_MGM_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t len,
                         uint8_t *ct, uint8_t *tag, size_t tag_len) {
  uint8_t full[BS];
  if (!mgm_params_ok(nonce, len, aad_len, tag_len))
    return -1;
  mgm_crypt(ctx, nonce, pt, ct, len);
  mgm_tag(ctx, nonce, aad, aad_len, ct, len, full);
  memcpy(tag, full, tag_len); /* MSB_S */
  gost_memzero(full, sizeof full);
  return 0;
}

int gost3413_mgm_decrypt(const kuz_ctx *ctx, const uint8_t nonce[GOST_MGM_NONCE_SIZE],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t len,
                         const uint8_t *tag, size_t tag_len, uint8_t *pt) {
  uint8_t full[BS], diff = 0;
  size_t i;
  if (!mgm_params_ok(nonce, len, aad_len, tag_len))
    return -1;
  mgm_tag(ctx, nonce, aad, aad_len, ct, len, full);
  for (i = 0; i < tag_len; i++) /* constant-time compare */
    diff |= (uint8_t)(full[i] ^ tag[i]);
  gost_memzero(full, sizeof full);
  if (diff != 0)
    return -1;
  mgm_crypt(ctx, nonce, ct, pt, len);
  return 0;
}
