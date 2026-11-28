/*
 * Known-answer tests for Streebog (GOST R 34.11-2012), HMAC_GOSTR3411_2012
 * and KDF_GOSTR3411_2012_256 (R 50.1.113-2016).
 *
 * Run with "-b" to also print a rough throughput benchmark.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "streebog.h"
#include "test_vectors_streebog.h"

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

/* Hash or HMAC a vector, feeding the input in chunks of the given size. */
static void run(const streebog_vector *v, size_t chunk, uint8_t *out) {
  size_t off = 0, n;
  if (v->key) {
    hmac_streebog_ctx c;
    hmac_streebog_init(&c, v->bits / 8, v->key, v->key_len);
    do {
      n = v->msg_len - off < chunk ? v->msg_len - off : chunk;
      hmac_streebog_update(&c, v->msg + off, n);
      off += n;
    } while (off < v->msg_len);
    hmac_streebog_final(&c, out);
  } else {
    streebog_ctx c;
    streebog_init(&c, v->bits / 8);
    do {
      n = v->msg_len - off < chunk ? v->msg_len - off : chunk;
      streebog_update(&c, v->msg + off, n);
      off += n;
    } while (off < v->msg_len);
    streebog_final(&c, out);
  }
}

static void bench(void) {
  enum { LEN = 4096, N = 500 };
  static uint8_t buf[LEN];
  uint8_t out[64];
  clock_t t0 = clock();
  double s;
  int i;
  for (i = 0; i < N; i++) streebog512(buf, LEN, out);
  s = (double)(clock() - t0) / CLOCKS_PER_SEC;
  printf("bench: streebog %.2f MB/s (%.0f ns per 64-byte block)\n",
         (double)LEN * N / s / 1e6, s / ((double)N * LEN / 64) * 1e9);
}

int main(int argc, char **argv) {
  const size_t nv = sizeof streebog_vectors / sizeof streebog_vectors[0];
  uint8_t out[64], out2[64];
  char name[160];
  size_t i;

#ifdef STREEBOG_SMALL
  printf("(STREEBOG_SMALL build)\n");
#endif

  for (i = 0; i < nv; i++) {
    const streebog_vector *v = &streebog_vectors[i];
    snprintf(name, sizeof name, "%s-%u %s", v->key ? "HMAC" : "Streebog", v->bits, v->name);
    run(v, v->msg_len ? v->msg_len : 1, out);
    check(name, out, v->out, v->bits / 8);
  }

  /* Incremental API: byte-at-a-time and odd chunk sizes give the same result. */
  {
    int ok = 1;
    for (i = 0; i < nv; i++) {
      const streebog_vector *v = &streebog_vectors[i];
      size_t chunks[] = {1, 7, 63, 64, 65};
      size_t c;
      for (c = 0; c < sizeof chunks / sizeof chunks[0]; c++) {
        run(v, chunks[c], out);
        if (memcmp(out, v->out, v->bits / 8) != 0) ok = 0;
      }
    }
    printf("%s  incremental update, chunk sizes 1/7/63/64/65 on all vectors\n",
           ok ? "PASS" : "FAIL");
    if (!ok) failures++;
  }

  /* Longer random messages: one-shot vs random-split incremental. */
  {
    static uint8_t msg[1000];
    int ok = 1, t;
    srand(12345);
    for (i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)rand();
    for (t = 0; t < 200; t++) {
      size_t len = (size_t)rand() % sizeof msg, off = 0;
      unsigned bits = (t & 1) ? 256 : 512;
      streebog_ctx c;
      if (bits == 256) streebog256(msg, len, out); else streebog512(msg, len, out);
      streebog_init(&c, bits / 8);
      while (off < len) {
        size_t n = 1 + (size_t)rand() % 130;
        if (n > len - off) n = len - off;
        streebog_update(&c, msg + off, n);
        off += n;
      }
      streebog_final(&c, out2);
      if (memcmp(out, out2, bits / 8) != 0) ok = 0;
    }
    printf("%s  random lengths/splits (200 messages up to 1000 bytes)\n", ok ? "PASS" : "FAIL");
    if (!ok) failures++;
  }

  /* KDF_GOSTR3411_2012_256, R 50.1.113-2016 4.4 / RFC 7836 B: the HMAC-256
     vector's data is exactly 01 || label || 00 || seed || 01 00. */
  {
    static const uint8_t label[4] = {0x26, 0xbd, 0xb8, 0x78};
    static const uint8_t seed[8] = {0xaf, 0x21, 0x43, 0x41, 0x45, 0x65, 0x63, 0x78};
    const streebog_vector *hv = NULL;
    for (i = 0; i < nv; i++)
      if (streebog_vectors[i].key && streebog_vectors[i].bits == 256) hv = &streebog_vectors[i];
    kdf_gostr3411_2012_256(hv->key, label, sizeof label, seed, sizeof seed, out);
    check("KDF_GOSTR3411_2012_256 (R 50.1.113-2016)", out, hv->out, 32);
  }

  /* HMAC with a key longer than the block (hashed first, RFC 2104). */
  {
    static uint8_t longkey[100];
    uint8_t hk[32];
    for (i = 0; i < sizeof longkey; i++) longkey[i] = (uint8_t)i;
    streebog256(longkey, sizeof longkey, hk);
    hmac_streebog256(longkey, sizeof longkey, "abc", 3, out);
    hmac_streebog256(hk, sizeof hk, "abc", 3, out2);
    check("HMAC-256 long key equals HMAC with hashed key", out, out2, 32);
  }

  {
    streebog_ctx c;
    int bad = streebog_init(&c, 48) == -1;
    printf("%s  init rejects digest size 48\n", bad ? "PASS" : "FAIL");
    if (!bad) failures++;
  }

  if (argc > 1 && strcmp(argv[1], "-b") == 0)
    bench();

  printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "ALL PASSED", failures);
  return failures ? 1 : 0;
}
