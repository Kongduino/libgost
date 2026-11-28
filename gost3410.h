/*
 * GOST R 34.10-2012 digital signatures and VKO_GOSTR3410_2012_256 key
 * agreement (R 50.1.113-2016, RFC 7836) on 256-bit prime-order curves.
 *
 * Encodings follow gost-engine / RFC 4491 / RFC 7836:
 *   private key   32 bytes, little-endian integer d, 0 < d < q
 *   public key    64 bytes, x || y, each little-endian
 *   digest        32 bytes (Streebog-256 output), read as little-endian
 *   signature     64 bytes, s || r, each big-endian
 *   UKM           little-endian integer, 1..32 bytes, nonzero
 *
 * Field and scalar arithmetic use 8 x 32-bit limbs in Montgomery form. Point
 * operations use complete addition formulas (Renes-Costello-Batina 2016) and
 * a Montgomery ladder, so operations on secret scalars run without
 * secret-dependent branches or memory accesses.
 */
#ifndef GOST3410_H
#define GOST3410_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GOST3410_PRIV_SIZE 32
#define GOST3410_PUB_SIZE  64
#define GOST3410_SIG_SIZE  64
#define GOST3410_KEK_SIZE  32

typedef struct {
  const char *name;
  uint32_t p_inv, q_inv; /* -m^-1 mod 2^32 */
  uint32_t p[8], p_rr[8], q[8], q_rr[8];
  uint32_t a[8], b[8], b3[8], gx[8], gy[8], one[8]; /* Montgomery form mod p */
} gost3410_curve;

/* id-tc26-gost-3410-12-256-paramSetB (= CryptoPro-A), recommended. */
extern const gost3410_curve gost3410_paramSetB;
/* GOST R 34.10-2012 test curve: for known-answer tests only. */
extern const gost3410_curve gost3410_test_curve;

/* Fills buf with len cryptographically secure random bytes; returns 0 on success. */
typedef int (*gost3410_rng)(void *rng_ctx, uint8_t *buf, size_t len);

/* All functions return 0 on success and -1 on failure or invalid input. */

int gost3410_keygen(const gost3410_curve *c, gost3410_rng rng, void *rng_ctx,
                    uint8_t priv[GOST3410_PRIV_SIZE], uint8_t pub[GOST3410_PUB_SIZE]);

int gost3410_public_key(const gost3410_curve *c, const uint8_t priv[GOST3410_PRIV_SIZE],
                        uint8_t pub[GOST3410_PUB_SIZE]);

/* Checks that pub is a point on the curve (prime order, so in the group). */
int gost3410_check_public(const gost3410_curve *c, const uint8_t pub[GOST3410_PUB_SIZE]);

int gost3410_sign(const gost3410_curve *c, const uint8_t priv[GOST3410_PRIV_SIZE],
                  const uint8_t digest[32], gost3410_rng rng, void *rng_ctx,
                  uint8_t sig[GOST3410_SIG_SIZE]);

/*
 * Signing with a caller-supplied k, for known-answer tests. k must be secret,
 * uniformly random and never reused: a repeated or biased k reveals the
 * private key. Use gost3410_sign() otherwise.
 */
int gost3410_sign_with_k(const gost3410_curve *c, const uint8_t priv[GOST3410_PRIV_SIZE],
                         const uint8_t digest[32], const uint8_t k[32],
                         uint8_t sig[GOST3410_SIG_SIZE]);

/* Returns 0 if the signature is valid, -1 otherwise. */
int gost3410_verify(const gost3410_curve *c, const uint8_t pub[GOST3410_PUB_SIZE],
                    const uint8_t digest[32], const uint8_t sig[GOST3410_SIG_SIZE]);

/*
 * VKO_GOSTR3410_2012_256: KEK = Streebog-256(LE(x) || LE(y)) where
 * (x, y) = (UKM * priv mod q) * peer_pub. Both parties obtain the same KEK.
 */
int gost3410_vko256(const gost3410_curve *c, const uint8_t priv[GOST3410_PRIV_SIZE],
                    const uint8_t peer_pub[GOST3410_PUB_SIZE], const uint8_t *ukm,
                    size_t ukm_len, uint8_t kek[GOST3410_KEK_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* GOST3410_H */
