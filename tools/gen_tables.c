/*
 * Generates kuznyechik_tables.h: S-boxes, GF(2^8) exp/log tables, the
 * linear transform L and its inverse as 16x16 matrices (stored as logs),
 * and the 32 key-schedule constants C_i = L(Vec128(i)).
 *
 * Build and run from the repository root:
 *   cc -O2 -o gen_tables tools/gen_tables.c && ./gen_tables > kuznyechik_tables.h
 *
 * Byte order follows GOST R 34.12-2015 notation: byte 0 is the most
 * significant byte (a_15), byte 15 the least significant (a_0).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t Pi[256] = {
  0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16,
  0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
  0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA,
  0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
  0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21,
  0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
  0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0,
  0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
  0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB,
  0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
  0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12,
  0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
  0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7,
  0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
  0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E,
  0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
  0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9,
  0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
  0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC,
  0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
  0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44,
  0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
  0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F,
  0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
  0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7,
  0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
  0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE,
  0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
  0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B,
  0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
  0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0,
  0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6
};

/* Coefficients of l(a_15, ..., a_0), indexed by array position 0..15. */
static const uint8_t lc[16] = {
  148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1
};

/* Multiplication in GF(2^8) mod p(x) = x^8 + x^7 + x^6 + x + 1. */
static uint8_t gmul(uint8_t a, uint8_t b) {
  uint8_t c = 0;
  while (b) {
    if (b & 1) c ^= a;
    a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0xc3 : 0));
    b >>= 1;
  }
  return c;
}

/* R: shift towards the low end, new byte 0 = l(a). */
static void R(uint8_t *a) {
  uint8_t x = 0;
  for (int i = 0; i < 16; i++) x ^= gmul(a[i], lc[i]);
  memmove(a + 1, a, 15);
  a[0] = x;
}

static void Rinv(uint8_t *a) {
  uint8_t x = a[0];
  memmove(a, a + 1, 15);
  a[15] = 0;
  for (int i = 0; i < 15; i++) x ^= gmul(a[i], lc[i]);
  /* a_0 position (index 15) has coefficient 1 */
  a[15] = x;
}

static void L(uint8_t *a)    { for (int i = 0; i < 16; i++) R(a); }
static void Linv(uint8_t *a) { for (int i = 0; i < 16; i++) Rinv(a); }

/*
 * exp table: 2*255 entries for log sums, then 255 zeros. log(0) is defined
 * as KUZ_LOG_ZERO (510), so exp[log(0) + m] == 0 for any matrix log m <= 254.
 * This makes multiplication branch-free.
 */
#define LOG_ZERO 510
static uint8_t ex[765];
static uint16_t lg[256];

static void print_u16(const char *name, const uint16_t *v, int n) {
  printf("static const uint16_t %s[%d] = {", name, n);
  for (int i = 0; i < n; i++)
    printf("%s%3u,", (i % 16) ? " " : "\n  ", v[i]);
  printf("\n};\n\n");
}

static void print_u8(const char *name, const uint8_t *v, int n) {
  printf("static const uint8_t %s[%d] = {", name, n);
  for (int i = 0; i < n; i++)
    printf("%s0x%02x,", (i % 16) ? " " : "\n  ", v[i]);
  printf("\n};\n\n");
}

int main(void) {
  /* Find a primitive element and build exp/log tables. */
  int g;
  for (g = 2; g < 256; g++) {
    uint8_t x = 1;
    int ord = 0;
    do { x = gmul(x, (uint8_t)g); ord++; } while (x != 1);
    if (ord == 255) break;
  }
  uint8_t x = 1;
  for (int i = 0; i < 255; i++) {
    ex[i] = ex[i + 255] = x;
    lg[x] = (uint8_t)i;
    x = gmul(x, (uint8_t)g);
  }
  lg[0] = LOG_ZERO; /* ex[510..764] stay zero */

  /* Matrices: column i of L is L(e_i). Stored column-major as logs. */
  uint8_t Lcol[16][16], Lic[16][16];
  for (int i = 0; i < 16; i++) {
    uint8_t e[16] = {0}, f[16] = {0};
    e[i] = 1; f[i] = 1;
    L(e); Linv(f);
    for (int j = 0; j < 16; j++) {
      if (e[j] == 0 || f[j] == 0) {
        fprintf(stderr, "zero matrix entry; table format needs a sentinel\n");
        return 1;
      }
      Lcol[i][j] = (uint8_t)lg[e[j]];
      Lic[i][j] = (uint8_t)lg[f[j]];
    }
  }

  /* Self-check: L(Linv(v)) == v for a sample vector. */
  uint8_t t[16];
  for (int i = 0; i < 16; i++) t[i] = (uint8_t)(i * 37 + 11);
  uint8_t u[16];
  memcpy(u, t, 16); Linv(u); L(u);
  if (memcmp(u, t, 16)) { fprintf(stderr, "L/Linv mismatch\n"); return 1; }

  uint8_t PiInv[256];
  for (int i = 0; i < 256; i++) PiInv[Pi[i]] = (uint8_t)i;

  uint8_t C[32][16];
  for (int i = 0; i < 32; i++) {
    memset(C[i], 0, 16);
    C[i][15] = (uint8_t)(i + 1);
    L(C[i]);
  }

  printf("/* Generated by tools/gen_tables.c -- do not edit. */\n");
  printf("#ifndef KUZNYECHIK_TABLES_H\n#define KUZNYECHIK_TABLES_H\n\n");
  printf("#include <stdint.h>\n\n");
  printf("/* GF(2^8) primitive element used for exp/log: 0x%02x */\n\n", g);
  print_u8("kuz_pi", Pi, 256);
  print_u8("kuz_pi_inv", PiInv, 256);
  printf("/* exp[0..509]: g^i (doubled), exp[510..764]: 0 (target of log(0)) */\n");
  print_u8("kuz_exp", ex, 765);
  printf("/* log_g(x); log(0) = 510 */\n");
  print_u16("kuz_log", lg, 256);
  printf("/* log of L matrix entries, column-major: kuz_L_log[in][out] */\n");
  print_u8("kuz_L_log_flat", &Lcol[0][0], 256);
  printf("/* log of L^-1 matrix entries, column-major */\n");
  print_u8("kuz_Linv_log_flat", &Lic[0][0], 256);
  printf("/* Key schedule constants C_1..C_32 */\n");
  print_u8("kuz_C_flat", &C[0][0], 512);
  printf("#endif /* KUZNYECHIK_TABLES_H */\n");
  return 0;
}
