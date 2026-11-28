/*
 * libgost public API: thin, validated wrappers over the library modules.
 */
#include "gost_api.h"
#include "gost3410.h"
#include "gost3413.h"
#include "kuznyechik.h"
#include "streebog.h"

#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#  include <stdlib.h> /* arc4random_buf */
#  define GOST_HAVE_ARC4RANDOM 1
#elif defined(__linux__)
#  include <errno.h>
#  include <sys/random.h>
#elif defined(_WIN32)
#  include <windows.h>
#  include <bcrypt.h>
#  pragma comment(lib, "bcrypt.lib")
#endif

/* A (pointer, length) pair is valid if the pointer is non-NULL or the length is 0. */
#define BUF_OK(p, n) ((p) != NULL || (n) == 0)

static const gost3410_curve *curve_of(int32_t id) {
  switch (id) {
  case GOST_CURVE_PARAMSET_B: return &gost3410_paramSetB;
  case GOST_CURVE_TEST:       return &gost3410_test_curve;
  default:                    return NULL;
  }
}

/* ================================================================ basics */

int32_t gost_version(void) { return GOST_API_VERSION; }

const char *gost_version_string(void) { return "libgost 1.0.0"; }

const char *gost_error_string(int32_t code) {
  switch (code) {
  case GOST_OK:           return "success";
  case GOST_ERR_PARAM:    return "invalid parameter";
  case GOST_ERR_AUTH:     return "authentication failed";
  case GOST_ERR_KEY:      return "invalid key";
  case GOST_ERR_RNG:      return "random number generator failed";
  case GOST_ERR_NOMEM:    return "out of memory";
  case GOST_ERR_SELFTEST: return "self-test failed";
  default:                return "unknown error";
  }
}

int32_t gost_random(uint8_t *buf, size_t len) {
  if (!BUF_OK(buf, len))
    return GOST_ERR_PARAM;
  if (len == 0)
    return GOST_OK;
#if defined(GOST_HAVE_ARC4RANDOM)
  arc4random_buf(buf, len);
  return GOST_OK;
#elif defined(__linux__)
  while (len) {
    ssize_t n = getrandom(buf, len, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      return GOST_ERR_RNG;
    }
    buf += n;
    len -= (size_t)n;
  }
  return GOST_OK;
#elif defined(_WIN32)
  return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0
             ? GOST_OK : GOST_ERR_RNG;
#else
#  error "no system random number generator for this platform"
#endif
}

/* RNG adapter for gost3410.c; records failures so they can be reported. */
static int rng_cb(void *ctx, uint8_t *buf, size_t len) {
  if (gost_random(buf, len) != GOST_OK) {
    *(int *)ctx = 1;
    return -1;
  }
  return 0;
}

/* ====================================================== Kuznyechik block */

int32_t gost_kuz_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
  kuz_ctx ctx;
  if (!key || !in || !out)
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  kuz_encrypt_block(&ctx, in, out);
  kuz_clear(&ctx);
  return GOST_OK;
}

int32_t gost_kuz_decrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16]) {
  kuz_ctx ctx;
  if (!key || !in || !out)
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  kuz_decrypt_block(&ctx, in, out);
  kuz_clear(&ctx);
  return GOST_OK;
}

/* ================================================== GOST R 34.13 modes */

int32_t gost_ctr(const uint8_t key[32], const uint8_t iv[8], const uint8_t *in, uint8_t *out,
                 size_t len) {
  kuz_ctx ctx;
  if (!key || !iv || !BUF_OK(in, len) || !BUF_OK(out, len))
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  gost3413_ctr(&ctx, iv, in, out, len);
  kuz_clear(&ctx);
  return GOST_OK;
}

int32_t gost_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t *mac,
                 size_t mac_len) {
  kuz_ctx ctx;
  if (!key || !BUF_OK(msg, len) || !mac || mac_len < 1 || mac_len > 16)
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  gost3413_mac(&ctx, msg, len, mac, mac_len);
  kuz_clear(&ctx);
  return GOST_OK;
}

/* =========================================== MGM authenticated encryption */

int32_t gost_mgm_encrypt(const uint8_t key[32], const uint8_t nonce[16], const uint8_t *aad,
                         size_t aad_len, const uint8_t *pt, size_t len, uint8_t *ct,
                         uint8_t *tag, size_t tag_len) {
  kuz_ctx ctx;
  int r;
  if (!key || !nonce || !tag || !BUF_OK(aad, aad_len) || !BUF_OK(pt, len) || !BUF_OK(ct, len))
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  r = gost3413_mgm_encrypt(&ctx, nonce, aad, aad_len, pt, len, ct, tag, tag_len);
  kuz_clear(&ctx);
  return r == 0 ? GOST_OK : GOST_ERR_PARAM;
}

int32_t gost_mgm_decrypt(const uint8_t key[32], const uint8_t nonce[16], const uint8_t *aad,
                         size_t aad_len, const uint8_t *ct, size_t len, const uint8_t *tag,
                         size_t tag_len, uint8_t *pt) {
  kuz_ctx ctx;
  int r;
  if (!key || !nonce || !tag || !BUF_OK(aad, aad_len) || !BUF_OK(ct, len) || !BUF_OK(pt, len))
    return GOST_ERR_PARAM;
  /* Separate parameter errors from authentication failures. */
  if ((nonce[0] & 0x80) || tag_len < GOST_MGM_TAG_MIN || tag_len > GOST_MGM_TAG_MAX)
    return GOST_ERR_PARAM;
  kuz_set_key(&ctx, key);
  r = gost3413_mgm_decrypt(&ctx, nonce, aad, aad_len, ct, len, tag, tag_len, pt);
  kuz_clear(&ctx);
  return r == 0 ? GOST_OK : GOST_ERR_AUTH;
}

/* ============================================================== Streebog */

int32_t gost_streebog256(const uint8_t *data, size_t len, uint8_t out[32]) {
  if (!BUF_OK(data, len) || !out)
    return GOST_ERR_PARAM;
  streebog256(data, len, out);
  return GOST_OK;
}

int32_t gost_streebog512(const uint8_t *data, size_t len, uint8_t out[64]) {
  if (!BUF_OK(data, len) || !out)
    return GOST_ERR_PARAM;
  streebog512(data, len, out);
  return GOST_OK;
}

void *gost_streebog_new(int32_t bits) {
  streebog_ctx *c;
  if (bits != 256 && bits != 512)
    return NULL;
  c = (streebog_ctx *)malloc(sizeof *c);
  if (c)
    streebog_init(c, (unsigned)bits / 8);
  return c;
}

int32_t gost_streebog_update(void *handle, const uint8_t *data, size_t len) {
  if (!handle || !BUF_OK(data, len))
    return GOST_ERR_PARAM;
  streebog_update((streebog_ctx *)handle, data, len);
  return GOST_OK;
}

int32_t gost_streebog_final(void *handle, uint8_t *out) {
  if (!handle || !out)
    return GOST_ERR_PARAM;
  streebog_final((streebog_ctx *)handle, out); /* also wipes the context */
  free(handle);
  return GOST_OK;
}

void gost_streebog_free(void *handle) {
  if (handle) {
    gost_memzero(handle, sizeof(streebog_ctx));
    free(handle);
  }
}

/* ========================================================== HMAC and KDF */

int32_t gost_hmac256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                     uint8_t out[32]) {
  if (!BUF_OK(key, key_len) || !BUF_OK(data, len) || !out)
    return GOST_ERR_PARAM;
  hmac_streebog256(key, key_len, data, len, out);
  return GOST_OK;
}

int32_t gost_hmac512(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                     uint8_t out[64]) {
  if (!BUF_OK(key, key_len) || !BUF_OK(data, len) || !out)
    return GOST_ERR_PARAM;
  hmac_streebog512(key, key_len, data, len, out);
  return GOST_OK;
}

int32_t gost_kdf256(const uint8_t key[32], const uint8_t *label, size_t label_len,
                    const uint8_t *seed, size_t seed_len, uint8_t out[32]) {
  if (!key || !BUF_OK(label, label_len) || !BUF_OK(seed, seed_len) || !out)
    return GOST_ERR_PARAM;
  kdf_gostr3411_2012_256(key, label, label_len, seed, seed_len, out);
  return GOST_OK;
}

/* ================================================= GOST R 34.10 and VKO */

int32_t gost_keygen(int32_t curve, uint8_t priv[32], uint8_t pub[64]) {
  const gost3410_curve *c = curve_of(curve);
  int rng_failed = 0;
  if (!c || !priv || !pub)
    return GOST_ERR_PARAM;
  if (gost3410_keygen(c, rng_cb, &rng_failed, priv, pub) != 0)
    return rng_failed ? GOST_ERR_RNG : GOST_ERR_KEY;
  return GOST_OK;
}

int32_t gost_public_key(int32_t curve, const uint8_t priv[32], uint8_t pub[64]) {
  const gost3410_curve *c = curve_of(curve);
  if (!c || !priv || !pub)
    return GOST_ERR_PARAM;
  return gost3410_public_key(c, priv, pub) == 0 ? GOST_OK : GOST_ERR_KEY;
}

int32_t gost_check_public_key(int32_t curve, const uint8_t pub[64]) {
  const gost3410_curve *c = curve_of(curve);
  if (!c || !pub)
    return GOST_ERR_PARAM;
  return gost3410_check_public(c, pub) == 0 ? GOST_OK : GOST_ERR_KEY;
}

int32_t gost_sign(int32_t curve, const uint8_t priv[32], const uint8_t digest[32],
                  uint8_t sig[64]) {
  const gost3410_curve *c = curve_of(curve);
  int rng_failed = 0;
  if (!c || !priv || !digest || !sig)
    return GOST_ERR_PARAM;
  if (gost3410_sign(c, priv, digest, rng_cb, &rng_failed, sig) != 0)
    return rng_failed ? GOST_ERR_RNG : GOST_ERR_KEY;
  return GOST_OK;
}

int32_t gost_sign_message(int32_t curve, const uint8_t priv[32], const uint8_t *msg, size_t len,
                          uint8_t sig[64]) {
  uint8_t dg[32];
  int32_t r;
  if (!BUF_OK(msg, len))
    return GOST_ERR_PARAM;
  streebog256(msg, len, dg);
  r = gost_sign(curve, priv, dg, sig);
  gost_memzero(dg, sizeof dg);
  return r;
}

int32_t gost_verify(int32_t curve, const uint8_t pub[64], const uint8_t digest[32],
                    const uint8_t sig[64]) {
  const gost3410_curve *c = curve_of(curve);
  if (!c || !pub || !digest || !sig)
    return GOST_ERR_PARAM;
  if (gost3410_check_public(c, pub) != 0)
    return GOST_ERR_KEY;
  return gost3410_verify(c, pub, digest, sig) == 0 ? GOST_OK : GOST_ERR_AUTH;
}

int32_t gost_verify_message(int32_t curve, const uint8_t pub[64], const uint8_t *msg, size_t len,
                            const uint8_t sig[64]) {
  uint8_t dg[32];
  if (!BUF_OK(msg, len))
    return GOST_ERR_PARAM;
  streebog256(msg, len, dg);
  return gost_verify(curve, pub, dg, sig);
}

int32_t gost_vko256(int32_t curve, const uint8_t priv[32], const uint8_t peer_pub[64],
                    const uint8_t *ukm, size_t ukm_len, uint8_t kek[32]) {
  const gost3410_curve *c = curve_of(curve);
  size_t i;
  uint8_t any = 0;
  if (!c || !priv || !peer_pub || !ukm || ukm_len < 1 || ukm_len > 32 || !kek)
    return GOST_ERR_PARAM;
  for (i = 0; i < ukm_len; i++)
    any |= ukm[i];
  if (!any)
    return GOST_ERR_PARAM;
  if (gost3410_check_public(c, peer_pub) != 0)
    return GOST_ERR_KEY;
  return gost3410_vko256(c, priv, peer_pub, ukm, ukm_len, kek) == 0 ? GOST_OK : GOST_ERR_KEY;
}

/* ============================================================ self-test */

static int hexeq(const uint8_t *got, const char *hex, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    unsigned v;
    char a = hex[2 * i], b = hex[2 * i + 1];
    v = (unsigned)((a <= '9' ? a - '0' : (a | 0x20) - 'a' + 10) << 4);
    v |= (unsigned)(b <= '9' ? b - '0' : (b | 0x20) - 'a' + 10);
    if (got[i] != v)
      return 0;
  }
  return 1;
}

static void unhex(uint8_t *out, const char *hex, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    char a = hex[2 * i], b = hex[2 * i + 1];
    out[i] = (uint8_t)(((a <= '9' ? a - '0' : (a | 0x20) - 'a' + 10) << 4) |
                       (b <= '9' ? b - '0' : (b | 0x20) - 'a' + 10));
  }
}

int32_t gost_selftest(void) {
  /* GOST R 34.12-2015 A.1 / 34.13-2015 A.1 key */
  static const char *K =
      "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef";
  uint8_t key[32], buf[64], out[64], tag[16], nonce[16], d[32], pub[64], dg[32], k[32];
  int ok = 1;

  unhex(key, K, 32);

  /* Kuznyechik, GOST R 34.12-2015 A.1 */
  unhex(buf, "1122334455667700ffeeddccbbaa9988", 16);
  gost_kuz_encrypt_block(key, buf, out);
  ok &= hexeq(out, "7f679d90bebc24305a468d42b9d4edcd", 16);
  gost_kuz_decrypt_block(key, out, out);
  ok &= memcmp(out, buf, 16) == 0;

  /* CTR, GOST R 34.13-2015 A.1.2 (first block) */
  unhex(nonce, "1234567890abcef0", 8);
  gost_ctr(key, nonce, buf, out, 16);
  ok &= hexeq(out, "f195d8bec10ed1dbd57b5fa240bda1b8", 16);

  /* MGM, RFC 9058 A.1.2 (AAD only) */
  unhex(key, "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88", 32);
  unhex(nonce, "1122334455667700ffeeddccbbaa9988", 16);
  memset(buf, 0x01, 16);
  ok &= gost_mgm_encrypt(key, nonce, buf, 16, NULL, 0, NULL, tag, 16) == GOST_OK;
  ok &= hexeq(tag, "7901e9ea2085cd247ed249695f9f8a85", 16);

  /* Streebog-256, M1 (RFC 6986 10.1.2), byte-array form */
  gost_streebog256((const uint8_t *)"012345678901234567890123456789012345678901234567890123456789012",
                   63, out);
  ok &= hexeq(out, "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500", 32);

  /* HMAC_GOSTR3411_2012_256, R 50.1.113-2016 A.1.1 */
  {
    int i;
    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;
  }
  unhex(buf, "0126bdb87800af214341456563780100", 16);
  gost_hmac256(key, 32, buf, 16, out);
  ok &= hexeq(out, "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9", 32);

  /* GOST R 34.10-2012, RFC 7091 section 7 (test curve), little-endian encodings */
  unhex(d, "283bec9198ce191dee7e39491f96601bc1729ad39d35ed10beb99b78de9a927a", 32);
  unhex(dg, "e53e042b67e6ec678e2e02b12a0352ce1fc6eee0529cc088119ad872b3c1fb2d", 32);
  unhex(k, "b3eadc944592ed4fe67f5be91438e36d957bcc6fcfc8232812d3bc209b5c1077", 32);
  ok &= gost_public_key(GOST_CURVE_TEST, d, pub) == GOST_OK;
  ok &= hexeq(pub, "0bd86fe5d8db89668f789b4e1dba8585c5508b45ec5b59d8906ddb70e2492b7f"
                   "da77ff871a10fbdf2766d293c5d164afbb3c7b973a41c885d11d70d689b4f126", 64);
  ok &= gost3410_sign_with_k(&gost3410_test_curve, d, dg, k, out) == 0;
  ok &= hexeq(out, "01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40"
                   "41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493", 64);
  ok &= gost_verify(GOST_CURVE_TEST, pub, dg, out) == GOST_OK;
  out[0] ^= 1;
  ok &= gost_verify(GOST_CURVE_TEST, pub, dg, out) == GOST_ERR_AUTH;

  /* VKO agreement and sign/verify round trip on paramSetB */
  {
    uint8_t pa[32], qa[64], pb[32], qb[64], ka[32], kb[32], ukm[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    ok &= gost_keygen(GOST_CURVE_PARAMSET_B, pa, qa) == GOST_OK;
    ok &= gost_keygen(GOST_CURVE_PARAMSET_B, pb, qb) == GOST_OK;
    ok &= gost_vko256(GOST_CURVE_PARAMSET_B, pa, qb, ukm, 8, ka) == GOST_OK;
    ok &= gost_vko256(GOST_CURVE_PARAMSET_B, pb, qa, ukm, 8, kb) == GOST_OK;
    ok &= memcmp(ka, kb, 32) == 0;
    ok &= gost_sign_message(GOST_CURVE_PARAMSET_B, pa, ukm, 8, out) == GOST_OK;
    ok &= gost_verify_message(GOST_CURVE_PARAMSET_B, qa, ukm, 8, out) == GOST_OK;
    gost_memzero(pa, 32);
    gost_memzero(pb, 32);
    gost_memzero(ka, 32);
    gost_memzero(kb, 32);
  }

  gost_memzero(key, sizeof key);
  gost_memzero(d, sizeof d);
  gost_memzero(k, sizeof k);
  return ok ? GOST_OK : GOST_ERR_SELFTEST;
}
