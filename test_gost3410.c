/*
 * Tests for GOST R 34.10-2012 signatures and VKO_GOSTR3410_2012_256.
 *
 * - RFC 7091 section 7 (official example, test curve)
 * - paramSetB vectors from tools/gost3410_ref.py (which itself passes the
 *   official RFC 7091 and R 50.1.113-2016 vectors)
 * - negative tests and round trips with a random number generator
 *
 * Run with "-b" for timings.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "gost3410.h"
#include "streebog.h"
#include "test_vectors_gost3410.h"

static int failures = 0;

static void check(const char *name, const uint8_t *got, const uint8_t *exp, size_t n) {
  size_t i;
  if (memcmp(got, exp, n) == 0) {
    printf("PASS  %s\n", name);
    return;
  }
  failures++;
  printf("FAIL  %s\n  got: ", name);
  for (i = 0; i < n; i++) printf("%02x", got[i]);
  printf("\n  exp: ");
  for (i = 0; i < n; i++) printf("%02x", exp[i]);
  printf("\n");
}

static void check_true(const char *name, int cond) {
  printf("%s  %s\n", cond ? "PASS" : "FAIL", name);
  if (!cond) failures++;
}

/* Deterministic test RNG: Streebog-256(seed || counter). NOT for real use. */
typedef struct {
  uint32_t counter;
} test_rng;

static int rng_fn(void *ctx, uint8_t *buf, size_t len) {
  test_rng *r = (test_rng *)ctx;
  uint8_t in[8] = {'t', 'e', 's', 't'}, out[32];
  size_t n;
  while (len) {
    in[4] = (uint8_t)r->counter;
    in[5] = (uint8_t)(r->counter >> 8);
    in[6] = (uint8_t)(r->counter >> 16);
    in[7] = (uint8_t)(r->counter >> 24);
    r->counter++;
    streebog256(in, sizeof in, out);
    n = len < 32 ? len : 32;
    memcpy(buf, out, n);
    buf += n;
    len -= n;
  }
  return 0;
}

static int failing_rng(void *ctx, uint8_t *buf, size_t len) {
  (void)ctx; (void)buf; (void)len;
  return -1;
}

static double now(void) { return (double)clock() / CLOCKS_PER_SEC; }

static void bench(void) {
  const gost3410_curve *c = &gost3410_paramSetB;
  test_rng rng = {1000};
  uint8_t priv[32], pub[64], sig[64], dg[32] = {1}, kek[32];
  int i, n = 20;
  double t;

  gost3410_keygen(c, rng_fn, &rng, priv, pub);
  t = now();
  for (i = 0; i < n; i++) gost3410_keygen(c, rng_fn, &rng, priv, pub);
  printf("bench: keygen %.2f ms\n", (now() - t) / n * 1e3);
  t = now();
  for (i = 0; i < n; i++) gost3410_sign(c, priv, dg, rng_fn, &rng, sig);
  printf("bench: sign   %.2f ms\n", (now() - t) / n * 1e3);
  t = now();
  for (i = 0; i < n; i++) gost3410_verify(c, pub, dg, sig);
  printf("bench: verify %.2f ms\n", (now() - t) / n * 1e3);
  t = now();
  for (i = 0; i < n; i++) gost3410_vko256(c, priv, pb_pub_B, pb_ukm8, 8, kek);
  printf("bench: vko256 %.2f ms\n", (now() - t) / n * 1e3);
}

int main(int argc, char **argv) {
  const gost3410_curve *c = &gost3410_paramSetB;
  const gost3410_curve *tc = &gost3410_test_curve;
  uint8_t pub[64], sig[64], bad[64], dg[32], kek[32], kek2[32];
  char name[96];
  int i;

  /* ---- RFC 7091 section 7 (test curve) ---- */
  check_true("RFC 7091 public key from private key",
             gost3410_public_key(tc, rfc7091_priv, pub) == 0);
  check("RFC 7091 Q = d*P", pub, rfc7091_pub, 64);
  check_true("RFC 7091 sign with k", gost3410_sign_with_k(tc, rfc7091_priv, rfc7091_digest,
                                                          rfc7091_k, sig) == 0);
  check("RFC 7091 signature (s || r)", sig, rfc7091_sig, 64);
  check_true("RFC 7091 verify", gost3410_verify(tc, rfc7091_pub, rfc7091_digest, rfc7091_sig) == 0);

  /* ---- paramSetB keys, signatures, VKO ---- */
  check_true("paramSetB public key A", gost3410_public_key(c, pb_priv_A, pub) == 0 &&
                                           memcmp(pub, pb_pub_A, 64) == 0);
  check_true("paramSetB public key B", gost3410_public_key(c, pb_priv_B, pub) == 0 &&
                                           memcmp(pub, pb_pub_B, 64) == 0);
  for (i = 0; i < PB_NSIG; i++) {
    streebog256(pb_msgs[i], pb_msg_lens[i], dg);
    gost3410_sign_with_k(c, pb_priv_A, dg, pb_ks[i], sig);
    snprintf(name, sizeof name, "paramSetB signature %d (%u-byte message)", i, pb_msg_lens[i]);
    check(name, sig, pb_sigs[i], 64);
    snprintf(name, sizeof name, "paramSetB verify %d", i);
    check_true(name, gost3410_verify(c, pb_pub_A, dg, pb_sigs[i]) == 0);
  }

  gost3410_vko256(c, pb_priv_A, pb_pub_B, pb_ukm8, sizeof pb_ukm8, kek);
  check("VKO256 A(priv) x B(pub), 8-byte UKM", kek, pb_vko256_ukm8, 32);
  gost3410_vko256(c, pb_priv_B, pb_pub_A, pb_ukm8, sizeof pb_ukm8, kek);
  check("VKO256 B(priv) x A(pub), 8-byte UKM", kek, pb_vko256_ukm8, 32);
  gost3410_vko256(c, pb_priv_A, pb_pub_B, pb_ukm1, sizeof pb_ukm1, kek);
  check("VKO256 UKM = 1", kek, pb_vko256_ukm1, 32);

  /* ---- negative tests ---- */
  streebog256(pb_msgs[1], pb_msg_lens[1], dg);
  memcpy(bad, pb_sigs[1], 64);
  bad[40] ^= 1;
  check_true("verify rejects modified r", gost3410_verify(c, pb_pub_A, dg, bad) == -1);
  memcpy(bad, pb_sigs[1], 64);
  bad[5] ^= 1;
  check_true("verify rejects modified s", gost3410_verify(c, pb_pub_A, dg, bad) == -1);
  dg[0] ^= 1;
  check_true("verify rejects other digest", gost3410_verify(c, pb_pub_A, dg, pb_sigs[1]) == -1);
  dg[0] ^= 1;
  check_true("verify rejects other public key", gost3410_verify(c, pb_pub_B, dg, pb_sigs[1]) == -1);
  memset(bad, 0, 64);
  check_true("verify rejects r = s = 0", gost3410_verify(c, pb_pub_A, dg, bad) == -1);
  memset(bad, 0xff, 64);
  check_true("verify rejects r, s >= q", gost3410_verify(c, pb_pub_A, dg, bad) == -1);

  memcpy(bad, pb_pub_B, 64);
  bad[0] ^= 1;
  check_true("check_public rejects point off the curve", gost3410_check_public(c, bad) == -1);
  check_true("VKO rejects point off the curve",
             gost3410_vko256(c, pb_priv_A, bad, pb_ukm8, 8, kek) == -1);
  memset(bad, 0xff, 64);
  check_true("check_public rejects coordinates >= p", gost3410_check_public(c, bad) == -1);
  check_true("check_public accepts valid key", gost3410_check_public(c, pb_pub_A) == 0);
  {
    static const uint8_t zero_ukm[8] = {0};
    uint8_t zero_priv[32] = {0}, big_priv[32];
    memset(big_priv, 0xff, 32);
    check_true("VKO rejects UKM = 0", gost3410_vko256(c, pb_priv_A, pb_pub_B, zero_ukm, 8, kek) == -1);
    check_true("public_key rejects d = 0", gost3410_public_key(c, zero_priv, pub) == -1);
    check_true("public_key rejects d >= q", gost3410_public_key(c, big_priv, pub) == -1);
    check_true("sign fails cleanly when the RNG fails",
               gost3410_sign(c, pb_priv_A, dg, failing_rng, NULL, sig) == -1);
  }

  /* ---- round trips with a random generator ---- */
  {
    test_rng rng = {0};
    uint8_t pa[32], qa[64], pbk[32], qb[64], ukm[16];
    int ok = 1;
    for (i = 0; i < 10; i++) {
      ok &= gost3410_keygen(c, rng_fn, &rng, pa, qa) == 0;
      ok &= gost3410_keygen(c, rng_fn, &rng, pbk, qb) == 0;
      ok &= gost3410_check_public(c, qa) == 0;
      rng_fn(&rng, dg, 32);
      ok &= gost3410_sign(c, pa, dg, rng_fn, &rng, sig) == 0;
      ok &= gost3410_verify(c, qa, dg, sig) == 0;
      ok &= gost3410_verify(c, qb, dg, sig) == -1;
      rng_fn(&rng, ukm, sizeof ukm);
      ok &= gost3410_vko256(c, pa, qb, ukm, sizeof ukm, kek) == 0;
      ok &= gost3410_vko256(c, pbk, qa, ukm, sizeof ukm, kek2) == 0;
      ok &= memcmp(kek, kek2, 32) == 0;
    }
    check_true("10 random keygen / sign / verify / VKO agreement round trips", ok);
  }
  {
    /* Test curve has q ~ 2^255: exercises rejection sampling in keygen. */
    test_rng rng = {500};
    uint8_t pa[32], qa[64];
    int ok = 1;
    for (i = 0; i < 5; i++) {
      ok &= gost3410_keygen(tc, rng_fn, &rng, pa, qa) == 0;
      rng_fn(&rng, dg, 32);
      ok &= gost3410_sign(tc, pa, dg, rng_fn, &rng, sig) == 0;
      ok &= gost3410_verify(tc, qa, dg, sig) == 0;
    }
    check_true("5 random round trips on the test curve", ok);
  }

  if (argc > 1 && strcmp(argv[1], "-b") == 0)
    bench();

  printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "ALL PASSED", failures);
  return failures ? 1 : 0;
}
