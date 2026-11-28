/*
 * Tests libgost through its public API only (gost_api.h), linked against the
 * shared library -- the same way a Xojo, Python or Swift program uses it.
 */
#include <stdio.h>
#include <string.h>

#include "gost_api.h"

static int failures = 0;

static void check(const char *name, int cond) {
  printf("%s  %s\n", cond ? "PASS" : "FAIL", name);
  if (!cond) failures++;
}

static void unhex(uint8_t *out, const char *hex) {
  size_t i, n = strlen(hex) / 2;
  for (i = 0; i < n; i++) {
    unsigned v;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = (uint8_t)v;
  }
}

int main(void) {
  uint8_t key[32], iv[8], nonce[16], buf[256], ct[256], pt[256], tag[16], h[64], h2[64];
  uint8_t priv[32], pub[64], priv2[32], pub2[64], sig[64], kek[32], kek2[32], ukm[16];
  const char *msg = "Meshtastic GOST demo";
  size_t mlen = strlen(msg);
  void *hh;
  size_t i;

  printf("%s (0x%06x)\n", gost_version_string(), (unsigned)gost_version());
  check("gost_selftest", gost_selftest() == GOST_OK);
  check("gost_error_string", strcmp(gost_error_string(GOST_ERR_AUTH), "authentication failed") == 0 &&
                             strcmp(gost_error_string(12345), "unknown error") == 0);

  /* Block cipher */
  unhex(key, "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
  unhex(buf, "1122334455667700ffeeddccbbaa9988");
  gost_kuz_encrypt_block(key, buf, ct);
  unhex(h, "7f679d90bebc24305a468d42b9d4edcd");
  check("kuz_encrypt_block (34.12 A.1)", memcmp(ct, h, 16) == 0);
  gost_kuz_decrypt_block(key, ct, pt);
  check("kuz_decrypt_block", memcmp(pt, buf, 16) == 0);
  check("kuz_encrypt_block NULL -> PARAM", gost_kuz_encrypt_block(NULL, buf, ct) == GOST_ERR_PARAM);

  /* CTR and MAC */
  gost_random(iv, sizeof iv);
  gost_ctr(key, iv, (const uint8_t *)msg, ct, mlen);
  gost_ctr(key, iv, ct, pt, mlen);
  check("ctr round trip", memcmp(pt, msg, mlen) == 0);
  check("ctr empty input with NULL buffers", gost_ctr(key, iv, NULL, NULL, 0) == GOST_OK);
  check("mac length 0 -> PARAM", gost_mac(key, buf, 16, tag, 0) == GOST_ERR_PARAM);
  check("mac length 8", gost_mac(key, buf, 16, tag, 8) == GOST_OK);

  /* MGM */
  gost_random(nonce, sizeof nonce);
  nonce[0] &= 0x7f;
  check("mgm_encrypt", gost_mgm_encrypt(key, nonce, (const uint8_t *)"hdr", 3,
                                        (const uint8_t *)msg, mlen, ct, tag, 16) == GOST_OK);
  check("mgm_decrypt", gost_mgm_decrypt(key, nonce, (const uint8_t *)"hdr", 3, ct, mlen, tag, 16,
                                        pt) == GOST_OK && memcmp(pt, msg, mlen) == 0);
  ct[0] ^= 1;
  check("mgm_decrypt tampered -> AUTH", gost_mgm_decrypt(key, nonce, (const uint8_t *)"hdr", 3, ct,
                                                         mlen, tag, 16, pt) == GOST_ERR_AUTH);
  ct[0] ^= 1;
  check("mgm_decrypt wrong aad -> AUTH", gost_mgm_decrypt(key, nonce, (const uint8_t *)"hdx", 3, ct,
                                                          mlen, tag, 16, pt) == GOST_ERR_AUTH);
  nonce[0] |= 0x80;
  check("mgm nonce with MSB set -> PARAM",
        gost_mgm_encrypt(key, nonce, NULL, 0, buf, 16, ct, tag, 16) == GOST_ERR_PARAM);
  nonce[0] &= 0x7f;
  check("mgm tag length 17 -> PARAM",
        gost_mgm_encrypt(key, nonce, NULL, 0, buf, 16, ct, tag, 17) == GOST_ERR_PARAM);
  check("mgm empty message, empty aad",
        gost_mgm_encrypt(key, nonce, NULL, 0, NULL, 0, NULL, tag, 16) == GOST_OK &&
        gost_mgm_decrypt(key, nonce, NULL, 0, NULL, 0, tag, 16, NULL) == GOST_OK);

  /* Streebog: one-shot vs incremental */
  for (i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)i;
  gost_streebog512(buf, sizeof buf, h);
  hh = gost_streebog_new(512);
  for (i = 0; i < sizeof buf; i += 37)
    gost_streebog_update(hh, buf + i, sizeof buf - i < 37 ? sizeof buf - i : 37);
  gost_streebog_final(hh, h2);
  check("streebog512 incremental == one-shot", memcmp(h, h2, 64) == 0);
  check("streebog_new(384) -> NULL", gost_streebog_new(384) == NULL);
  hh = gost_streebog_new(256);
  gost_streebog_update(hh, buf, 10);
  gost_streebog_free(hh);
  gost_streebog_free(NULL);
  check("streebog_free on unfinished and NULL handles", 1);
  check("streebog256 of empty input", gost_streebog256(NULL, 0, h) == GOST_OK);

  /* HMAC, KDF */
  check("hmac256", gost_hmac256(key, 32, buf, 16, h) == GOST_OK);
  check("hmac512, empty key", gost_hmac512(NULL, 0, buf, 16, h) == GOST_OK);
  check("kdf256", gost_kdf256(key, (const uint8_t *)"label", 5, NULL, 0, h) == GOST_OK);

  /* Signatures */
  check("keygen", gost_keygen(GOST_CURVE_PARAMSET_B, priv, pub) == GOST_OK);
  check("public_key matches keygen", gost_public_key(GOST_CURVE_PARAMSET_B, priv, pub2) == GOST_OK &&
                                     memcmp(pub, pub2, 64) == 0);
  check("check_public_key", gost_check_public_key(GOST_CURVE_PARAMSET_B, pub) == GOST_OK);
  check("sign_message", gost_sign_message(GOST_CURVE_PARAMSET_B, priv, (const uint8_t *)msg, mlen,
                                          sig) == GOST_OK);
  check("verify_message", gost_verify_message(GOST_CURVE_PARAMSET_B, pub, (const uint8_t *)msg, mlen,
                                              sig) == GOST_OK);
  check("verify_message other text -> AUTH",
        gost_verify_message(GOST_CURVE_PARAMSET_B, pub, (const uint8_t *)msg, mlen - 1, sig) ==
            GOST_ERR_AUTH);
  gost_streebog256((const uint8_t *)msg, mlen, h);
  check("verify (digest) of sign_message", gost_verify(GOST_CURVE_PARAMSET_B, pub, h, sig) == GOST_OK);
  check("two signatures of one digest differ (random k)",
        gost_sign(GOST_CURVE_PARAMSET_B, priv, h, buf) == GOST_OK && memcmp(buf, sig, 64) != 0 &&
            gost_verify(GOST_CURVE_PARAMSET_B, pub, h, buf) == GOST_OK);
  pub2[3] ^= 1;
  check("verify with invalid public key -> KEY", gost_verify(GOST_CURVE_PARAMSET_B, pub2, h, sig) ==
                                                 GOST_ERR_KEY);
  check("bad curve id -> PARAM", gost_keygen(0, priv2, pub2) == GOST_ERR_PARAM);
  memset(priv2, 0, 32);
  check("public_key of zero private key -> KEY",
        gost_public_key(GOST_CURVE_PARAMSET_B, priv2, pub2) == GOST_ERR_KEY);

  /* VKO */
  gost_keygen(GOST_CURVE_PARAMSET_B, priv2, pub2);
  gost_random(ukm, sizeof ukm);
  ukm[0] |= 1;
  check("vko256 both sides agree",
        gost_vko256(GOST_CURVE_PARAMSET_B, priv, pub2, ukm, 16, kek) == GOST_OK &&
            gost_vko256(GOST_CURVE_PARAMSET_B, priv2, pub, ukm, 16, kek2) == GOST_OK &&
            memcmp(kek, kek2, 32) == 0);
  memset(ukm, 0, sizeof ukm);
  check("vko256 zero UKM -> PARAM", gost_vko256(GOST_CURVE_PARAMSET_B, priv, pub2, ukm, 16, kek) ==
                                    GOST_ERR_PARAM);

  printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "ALL PASSED", failures);
  return failures ? 1 : 0;
}
