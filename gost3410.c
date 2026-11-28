/*
 * GOST R 34.10-2012 (256-bit) signatures and VKO_GOSTR3410_2012_256.
 */
#include "gost3410.h"
#include "kuznyechik.h" /* gost_memzero */
#include "streebog.h"

#include <string.h>

#define N 8 /* 32-bit limbs */

typedef uint32_t bn[N];

typedef struct {
  bn X, Y, Z; /* homogeneous projective, Montgomery form; infinity = (0:1:0) */
} point;

/* ------------------------------------------------------- multiprecision -- */

static void bn_from_le(bn r, const uint8_t *b) {
  int i;
  for (i = 0; i < N; i++)
    r[i] = (uint32_t)b[4 * i] | ((uint32_t)b[4 * i + 1] << 8) |
           ((uint32_t)b[4 * i + 2] << 16) | ((uint32_t)b[4 * i + 3] << 24);
}

static void bn_to_le(uint8_t *b, const bn a) {
  int i;
  for (i = 0; i < N; i++) {
    b[4 * i] = (uint8_t)a[i];
    b[4 * i + 1] = (uint8_t)(a[i] >> 8);
    b[4 * i + 2] = (uint8_t)(a[i] >> 16);
    b[4 * i + 3] = (uint8_t)(a[i] >> 24);
  }
}

static void bn_from_be(bn r, const uint8_t *b) {
  uint8_t t[32];
  int i;
  for (i = 0; i < 32; i++)
    t[i] = b[31 - i];
  bn_from_le(r, t);
}

static void bn_to_be(uint8_t *b, const bn a) {
  uint8_t t[32];
  int i;
  bn_to_le(t, a);
  for (i = 0; i < 32; i++)
    b[i] = t[31 - i];
}

/* r = a + b, returns carry */
static uint32_t bn_add(bn r, const bn a, const bn b) {
  uint64_t c = 0;
  int i;
  for (i = 0; i < N; i++) {
    c += (uint64_t)a[i] + b[i];
    r[i] = (uint32_t)c;
    c >>= 32;
  }
  return (uint32_t)c;
}

/* r = a - b, returns borrow (0 or 1) */
static uint32_t bn_sub(bn r, const bn a, const bn b) {
  uint64_t c = 0;
  int i;
  for (i = 0; i < N; i++) {
    c = (uint64_t)a[i] - b[i] - c;
    r[i] = (uint32_t)c;
    c = (c >> 32) & 1;
  }
  return (uint32_t)c;
}

/* r = mask ? a : r, mask is 0 or 0xffffffff */
static void bn_cmov(bn r, const bn a, uint32_t mask) {
  int i;
  for (i = 0; i < N; i++)
    r[i] ^= mask & (r[i] ^ a[i]);
}

static uint32_t bn_is_zero(const bn a) {
  uint32_t x = 0;
  int i;
  for (i = 0; i < N; i++)
    x |= a[i];
  return 1 & ((x - 1) >> 31) & ~(x >> 31); /* 1 if x == 0 */
}

/* 1 if a < m */
static uint32_t bn_lt(const bn a, const bn m) {
  bn t;
  return bn_sub(t, a, m);
}

static int bn_eq(const bn a, const bn b) {
  uint32_t x = 0;
  int i;
  for (i = 0; i < N; i++)
    x |= a[i] ^ b[i];
  return x == 0;
}

/* r = a * b * 2^-256 mod m (CIOS). Inputs a, b < 2^256 with a*b < 2^256 * m;
   output < m. r may alias a or b. */
static void mont_mul(bn r, const bn a, const bn b, const bn m, uint32_t minv) {
  uint32_t t[N + 2];
  uint64_t c;
  uint32_t u, mask;
  bn s;
  int i, j;

  memset(t, 0, sizeof t);
  for (i = 0; i < N; i++) {
    c = 0;
    for (j = 0; j < N; j++) {
      c += (uint64_t)t[j] + (uint64_t)a[j] * b[i];
      t[j] = (uint32_t)c;
      c >>= 32;
    }
    c += t[N];
    t[N] = (uint32_t)c;
    t[N + 1] = (uint32_t)(c >> 32);

    u = t[0] * minv;
    c = ((uint64_t)t[0] + (uint64_t)u * m[0]) >> 32;
    for (j = 1; j < N; j++) {
      c += (uint64_t)t[j] + (uint64_t)u * m[j];
      t[j - 1] = (uint32_t)c;
      c >>= 32;
    }
    c += t[N];
    t[N - 1] = (uint32_t)c;
    t[N] = t[N + 1] + (uint32_t)(c >> 32);
  }
  /* t < 2m: subtract m once if t >= m */
  {
    uint32_t borrow = bn_sub(s, t, m);
    /* keep s if no borrow, or if t had a carry limb */
    mask = 0u - ((borrow ^ 1) | t[N]);
  }
  memcpy(r, t, sizeof(bn));
  bn_cmov(r, s, mask);
  gost_memzero(t, sizeof t);
  gost_memzero(s, sizeof s);
}

/* r = (a + b) mod m, a, b < m */
static void mod_add(bn r, const bn a, const bn b, const bn m) {
  bn t;
  uint32_t carry = bn_add(r, a, b);
  uint32_t borrow = bn_sub(t, r, m);
  bn_cmov(r, t, 0u - (carry | (borrow ^ 1)));
}

/* r = (a - b) mod m, a, b < m */
static void mod_sub(bn r, const bn a, const bn b, const bn m) {
  bn t;
  uint32_t borrow = bn_sub(r, a, b);
  bn_add(t, r, m);
  bn_cmov(r, t, 0u - borrow);
}

/* r = a^(m-2) in Montgomery form (Fermat inversion; m is a public prime). */
static void mont_inv(bn r, const bn a, const bn m, uint32_t minv, const bn one) {
  bn e, acc;
  static const bn two = {2, 0, 0, 0, 0, 0, 0, 0};
  int i;
  bn_sub(e, m, two);
  memcpy(acc, one, sizeof acc);
  for (i = 255; i >= 0; i--) {
    mont_mul(acc, acc, acc, m, minv);
    if ((e[i / 32] >> (i % 32)) & 1) /* exponent is public */
      mont_mul(acc, acc, a, m, minv);
  }
  memcpy(r, acc, sizeof acc);
  gost_memzero(acc, sizeof acc);
}

/* ------------------------------------------------------------- field Fp -- */

#define FMUL(r, a, b) mont_mul(r, a, b, c->p, c->p_inv)
#define FADD(r, a, b) mod_add(r, a, b, c->p)
#define FSUB(r, a, b) mod_sub(r, a, b, c->p)

/* Montgomery form of 1 mod q (2^256 mod q) */
static void q_one(const gost3410_curve *c, bn r) {
  static const bn one = {1, 0, 0, 0, 0, 0, 0, 0};
  mont_mul(r, one, c->q_rr, c->q, c->q_inv);
}

/* r = x mod q for any 256-bit x (normal form in and out) */
static void reduce_q(const gost3410_curve *c, bn r, const bn x) {
  static const bn one = {1, 0, 0, 0, 0, 0, 0, 0};
  bn t;
  mont_mul(t, x, c->q_rr, c->q, c->q_inv); /* x * R mod q */
  mont_mul(r, t, one, c->q, c->q_inv);     /* x mod q */
  gost_memzero(t, sizeof t);
}

/* r = a * b mod q (normal form in and out) */
static void mul_q(const gost3410_curve *c, bn r, const bn a, const bn b) {
  bn t;
  mont_mul(t, a, c->q_rr, c->q, c->q_inv); /* a * R */
  mont_mul(r, t, b, c->q, c->q_inv);       /* a * b */
  gost_memzero(t, sizeof t);
}

/* ---------------------------------------------------------------- points -- */

/*
 * Complete addition for short Weierstrass curves y^2 = x^3 + ax + b,
 * Renes, Costello, Batina, "Complete addition formulas for prime order
 * elliptic curves" (2016), Algorithm 1. Valid for all inputs including
 * doubling and the point at infinity. R may alias P or Q.
 */
static void point_add(const gost3410_curve *c, point *R, const point *P, const point *Q) {
  bn t0, t1, t2, t3, t4, t5, X3, Y3, Z3;
  FMUL(t0, P->X, Q->X);
  FMUL(t1, P->Y, Q->Y);
  FMUL(t2, P->Z, Q->Z);
  FADD(t3, P->X, P->Y);
  FADD(t4, Q->X, Q->Y);
  FMUL(t3, t3, t4);
  FADD(t4, t0, t1);
  FSUB(t3, t3, t4);
  FADD(t4, P->X, P->Z);
  FADD(t5, Q->X, Q->Z);
  FMUL(t4, t4, t5);
  FADD(t5, t0, t2);
  FSUB(t4, t4, t5);
  FADD(t5, P->Y, P->Z);
  FADD(X3, Q->Y, Q->Z);
  FMUL(t5, t5, X3);
  FADD(X3, t1, t2);
  FSUB(t5, t5, X3);
  FMUL(Z3, c->a, t4);
  FMUL(X3, c->b3, t2);
  FADD(Z3, X3, Z3);
  FSUB(X3, t1, Z3);
  FADD(Z3, t1, Z3);
  FMUL(Y3, X3, Z3);
  FADD(t1, t0, t0);
  FADD(t1, t1, t0);
  FMUL(t2, c->a, t2);
  FMUL(t4, c->b3, t4);
  FADD(t1, t1, t2);
  FSUB(t2, t0, t2);
  FMUL(t2, c->a, t2);
  FADD(t4, t4, t2);
  FMUL(t0, t1, t4);
  FADD(Y3, Y3, t0);
  FMUL(t0, t5, t4);
  FMUL(X3, t3, X3);
  FSUB(X3, X3, t0);
  FMUL(t0, t3, t1);
  FMUL(Z3, t5, Z3);
  FADD(Z3, Z3, t0);
  memcpy(R->X, X3, sizeof(bn));
  memcpy(R->Y, Y3, sizeof(bn));
  memcpy(R->Z, Z3, sizeof(bn));
}

static void point_cswap(point *a, point *b, uint32_t bit) {
  uint32_t mask = 0u - bit, t;
  int i;
  for (i = 0; i < N; i++) {
    t = mask & (a->X[i] ^ b->X[i]); a->X[i] ^= t; b->X[i] ^= t;
    t = mask & (a->Y[i] ^ b->Y[i]); a->Y[i] ^= t; b->Y[i] ^= t;
    t = mask & (a->Z[i] ^ b->Z[i]); a->Z[i] ^= t; b->Z[i] ^= t;
  }
}

/* R = k * P, Montgomery ladder over all 256 bits of k. */
static void point_mul(const gost3410_curve *c, point *R, const bn k, const point *P) {
  point R0, R1;
  int i;
  memset(&R0, 0, sizeof R0);
  memcpy(R0.Y, c->one, sizeof(bn)); /* infinity */
  R1 = *P;
  for (i = 255; i >= 0; i--) {
    uint32_t bit = (k[i / 32] >> (i % 32)) & 1;
    point_cswap(&R0, &R1, bit);
    point_add(c, &R1, &R0, &R1);
    point_add(c, &R0, &R0, &R0);
    point_cswap(&R0, &R1, bit);
  }
  *R = R0;
  gost_memzero(&R0, sizeof R0);
  gost_memzero(&R1, sizeof R1);
}

static void point_generator(const gost3410_curve *c, point *G) {
  memcpy(G->X, c->gx, sizeof(bn));
  memcpy(G->Y, c->gy, sizeof(bn));
  memcpy(G->Z, c->one, sizeof(bn));
}

/* Affine coordinates in normal form. Returns -1 for the point at infinity. */
static int point_to_affine(const gost3410_curve *c, bn x, bn y, const point *P) {
  static const bn one = {1, 0, 0, 0, 0, 0, 0, 0};
  bn zi;
  if (bn_is_zero(P->Z))
    return -1;
  mont_inv(zi, P->Z, c->p, c->p_inv, c->one);
  FMUL(x, P->X, zi);
  FMUL(y, P->Y, zi);
  FMUL(x, x, one); /* leave Montgomery form */
  FMUL(y, y, one);
  gost_memzero(zi, sizeof zi);
  return 0;
}

/* Decode and validate a public key into a projective point. */
static int point_decode(const gost3410_curve *c, point *P, const uint8_t pub[64]) {
  bn x, y, lhs, rhs, t;
  bn_from_le(x, pub);
  bn_from_le(y, pub + 32);
  if (!bn_lt(x, c->p) || !bn_lt(y, c->p))
    return -1;
  FMUL(x, x, c->p_rr); /* to Montgomery form */
  FMUL(y, y, c->p_rr);
  /* y^2 == x^3 + a x + b */
  FMUL(lhs, y, y);
  FMUL(rhs, x, x);
  FADD(rhs, rhs, c->a);
  FMUL(rhs, rhs, x);
  FADD(rhs, rhs, c->b);
  FSUB(t, lhs, rhs);
  if (!bn_is_zero(t))
    return -1;
  memcpy(P->X, x, sizeof(bn));
  memcpy(P->Y, y, sizeof(bn));
  memcpy(P->Z, c->one, sizeof(bn));
  return 0;
}

/* 0 < d < q */
static int scalar_valid(const gost3410_curve *c, const bn d) {
  return !bn_is_zero(d) && bn_lt(d, c->q);
}

/* -------------------------------------------------------------- 34.10 API -- */

int gost3410_public_key(const gost3410_curve *c, const uint8_t priv[32], uint8_t pub[64]) {
  bn d, x, y;
  point G, Q;
  int ret = -1;
  bn_from_le(d, priv);
  if (!scalar_valid(c, d))
    goto out;
  point_generator(c, &G);
  point_mul(c, &Q, d, &G);
  if (point_to_affine(c, x, y, &Q) != 0)
    goto out;
  bn_to_le(pub, x);
  bn_to_le(pub + 32, y);
  ret = 0;
out:
  gost_memzero(d, sizeof d);
  gost_memzero(&Q, sizeof Q);
  return ret;
}

/* Draws a uniform scalar in [1, q-1] by rejection sampling. */
static int random_scalar(const gost3410_curve *c, gost3410_rng rng, void *rng_ctx, bn k) {
  uint8_t buf[32];
  int tries;
  for (tries = 0; tries < 128; tries++) {
    if (rng(rng_ctx, buf, sizeof buf) != 0)
      break;
    bn_from_le(k, buf);
    if (scalar_valid(c, k)) {
      gost_memzero(buf, sizeof buf);
      return 0;
    }
  }
  gost_memzero(buf, sizeof buf);
  gost_memzero(k, sizeof(bn));
  return -1;
}

int gost3410_keygen(const gost3410_curve *c, gost3410_rng rng, void *rng_ctx,
                    uint8_t priv[32], uint8_t pub[64]) {
  bn d;
  if (random_scalar(c, rng, rng_ctx, d) != 0)
    return -1;
  bn_to_le(priv, d);
  gost_memzero(d, sizeof d);
  if (gost3410_public_key(c, priv, pub) != 0) {
    gost_memzero(priv, 32);
    return -1;
  }
  return 0;
}

int gost3410_check_public(const gost3410_curve *c, const uint8_t pub[64]) {
  point P;
  return point_decode(c, &P, pub);
}

/* e = alpha mod q, e = 1 if zero (GOST R 34.10-2012 6.1 step 2) */
static void digest_to_e(const gost3410_curve *c, bn e, const uint8_t digest[32]) {
  static const bn one = {1, 0, 0, 0, 0, 0, 0, 0};
  bn a;
  bn_from_le(a, digest);
  reduce_q(c, e, a);
  bn_cmov(e, one, 0u - bn_is_zero(e));
}

/* Signs with scalar k; returns 1 if r or s is zero (caller picks a new k). */
static int sign_core(const gost3410_curve *c, const bn d, const bn e, const bn k,
                     uint8_t sig[64]) {
  bn x, y, r, s, t;
  point G, C;
  int ret = -1;
  point_generator(c, &G);
  point_mul(c, &C, k, &G);
  if (point_to_affine(c, x, y, &C) != 0)
    goto out;
  reduce_q(c, r, x);
  if (bn_is_zero(r)) {
    ret = 1;
    goto out;
  }
  mul_q(c, s, r, d); /* s = r*d + k*e mod q */
  mul_q(c, t, k, e);
  mod_add(s, s, t, c->q);
  if (bn_is_zero(s)) {
    ret = 1;
    goto out;
  }
  bn_to_be(sig, s);
  bn_to_be(sig + 32, r);
  ret = 0;
out:
  gost_memzero(&C, sizeof C);
  gost_memzero(s, sizeof s);
  gost_memzero(t, sizeof t);
  return ret;
}

int gost3410_sign_with_k(const gost3410_curve *c, const uint8_t priv[32],
                         const uint8_t digest[32], const uint8_t k[32], uint8_t sig[64]) {
  bn d, e, kk;
  int ret = -1;
  bn_from_le(d, priv);
  bn_from_le(kk, k);
  if (scalar_valid(c, d) && scalar_valid(c, kk)) {
    digest_to_e(c, e, digest);
    ret = sign_core(c, d, e, kk, sig) == 0 ? 0 : -1;
  }
  gost_memzero(d, sizeof d);
  gost_memzero(kk, sizeof kk);
  return ret;
}

int gost3410_sign(const gost3410_curve *c, const uint8_t priv[32], const uint8_t digest[32],
                  gost3410_rng rng, void *rng_ctx, uint8_t sig[64]) {
  bn d, e, k;
  int ret = -1, tries, r;
  bn_from_le(d, priv);
  if (!scalar_valid(c, d))
    goto out;
  digest_to_e(c, e, digest);
  for (tries = 0; tries < 16; tries++) {
    if (random_scalar(c, rng, rng_ctx, k) != 0)
      break;
    r = sign_core(c, d, e, k, sig);
    if (r <= 0) {
      ret = r;
      break;
    }
  }
out:
  gost_memzero(d, sizeof d);
  gost_memzero(k, sizeof k);
  return ret;
}

int gost3410_verify(const gost3410_curve *c, const uint8_t pub[64], const uint8_t digest[32],
                    const uint8_t sig[64]) {
  bn r, s, e, v, z1, z2, x, y, one_q;
  point G, Q, C1, C2;

  bn_from_be(s, sig);
  bn_from_be(r, sig + 32);
  if (!scalar_valid(c, r) || !scalar_valid(c, s))
    return -1;
  if (point_decode(c, &Q, pub) != 0)
    return -1;
  digest_to_e(c, e, digest);

  /* v = e^-1 mod q (Montgomery form), then z1 = s*v, z2 = -r*v (normal form) */
  q_one(c, one_q);
  mont_mul(v, e, c->q_rr, c->q, c->q_inv);
  mont_inv(v, v, c->q, c->q_inv, one_q);
  mont_mul(z1, s, v, c->q, c->q_inv);
  mont_mul(z2, r, v, c->q, c->q_inv);
  {
    static const bn zero = {0};
    mod_sub(z2, zero, z2, c->q);
  }

  point_generator(c, &G);
  point_mul(c, &C1, z1, &G);
  point_mul(c, &C2, z2, &Q);
  point_add(c, &C1, &C1, &C2);
  if (point_to_affine(c, x, y, &C1) != 0)
    return -1;
  reduce_q(c, x, x);
  return bn_eq(x, r) ? 0 : -1;
}

int gost3410_vko256(const gost3410_curve *c, const uint8_t priv[32], const uint8_t peer_pub[64],
                    const uint8_t *ukm, size_t ukm_len, uint8_t kek[32]) {
  uint8_t buf[64];
  bn d, u, t, x, y;
  point Q, K;
  int ret = -1;

  if (ukm_len == 0 || ukm_len > 32)
    return -1;
  memset(buf, 0, 32);
  memcpy(buf, ukm, ukm_len);
  bn_from_le(u, buf);
  bn_from_le(d, priv);
  if (!scalar_valid(c, d) || point_decode(c, &Q, peer_pub) != 0)
    goto out;
  reduce_q(c, u, u);
  if (bn_is_zero(u))
    goto out;
  mul_q(c, t, u, d); /* UKM * d mod q; cofactor is 1 for supported curves */
  point_mul(c, &K, t, &Q);
  if (point_to_affine(c, x, y, &K) != 0)
    goto out;
  bn_to_le(buf, x);
  bn_to_le(buf + 32, y);
  streebog256(buf, 64, kek);
  ret = 0;
out:
  gost_memzero(buf, sizeof buf);
  gost_memzero(d, sizeof d);
  gost_memzero(t, sizeof t);
  gost_memzero(x, sizeof x);
  gost_memzero(y, sizeof y);
  gost_memzero(&K, sizeof K);
  return ret;
}
