/*
 * Generates streebog_tables.h for GOST R 34.11-2012 (Streebog):
 *   - round constants C_1..C_12
 *   - matrix A of the linear transform l (for the compact build)
 *   - the combined LPS lookup table Ax[8][256] (16 KB, for the fast build)
 *
 * Build and run from the repository root:
 *   cc -O2 -I. -o gen_streebog tools/gen_streebog.c && ./gen_streebog > streebog_tables.h
 *
 * Constants use the byte-array convention common to implementations
 * (gost-engine, OpenSSL, Linux kernel): a 512-bit vector is 8 little-endian
 * 64-bit words, word 0 holding the least significant bits. A[0] multiplies
 * the most significant bit of a word (as in the standard).
 */
#include <stdint.h>
#include <stdio.h>

#include "kuznyechik_tables.h" /* kuz_pi: Streebog uses the same S-box */

static const uint64_t A[64] = {
  0x8e20faa72ba0b470ULL, 0x47107ddd9b505a38ULL, 0xad08b0e0c3282d1cULL, 0xd8045870ef14980eULL,
  0x6c022c38f90a4c07ULL, 0x3601161cf205268dULL, 0x1b8e0b0e798c13c8ULL, 0x83478b07b2468764ULL,
  0xa011d380818e8f40ULL, 0x5086e740ce47c920ULL, 0x2843fd2067adea10ULL, 0x14aff010bdd87508ULL,
  0x0ad97808d06cb404ULL, 0x05e23c0468365a02ULL, 0x8c711e02341b2d01ULL, 0x46b60f011a83988eULL,
  0x90dab52a387ae76fULL, 0x486dd4151c3dfdb9ULL, 0x24b86a840e90f0d2ULL, 0x125c354207487869ULL,
  0x092e94218d243cbaULL, 0x8a174a9ec8121e5dULL, 0x4585254f64090fa0ULL, 0xaccc9ca9328a8950ULL,
  0x9d4df05d5f661451ULL, 0xc0a878a0a1330aa6ULL, 0x60543c50de970553ULL, 0x302a1e286fc58ca7ULL,
  0x18150f14b9ec46ddULL, 0x0c84890ad27623e0ULL, 0x0642ca05693b9f70ULL, 0x0321658cba93c138ULL,
  0x86275df09ce8aaa8ULL, 0x439da0784e745554ULL, 0xafc0503c273aa42aULL, 0xd960281e9d1d5215ULL,
  0xe230140fc0802984ULL, 0x71180a8960409a42ULL, 0xb60c05ca30204d21ULL, 0x5b068c651810a89eULL,
  0x456c34887a3805b9ULL, 0xac361a443d1c8cd2ULL, 0x561b0d22900e4669ULL, 0x2b838811480723baULL,
  0x9bcf4486248d9f5dULL, 0xc3e9224312c8c1a0ULL, 0xeffa11af0964ee50ULL, 0xf97d86d98a327728ULL,
  0xe4fa2054a80b329cULL, 0x727d102a548b194eULL, 0x39b008152acb8227ULL, 0x9258048415eb419dULL,
  0x492c024284fbaec0ULL, 0xaa16012142f35760ULL, 0x550b8e9e21f7a530ULL, 0xa48b474f9ef5dc18ULL,
  0x70a6a56e2440598eULL, 0x3853dc371220a247ULL, 0x1ca76e95091051adULL, 0x0edd37c48a08a6d8ULL,
  0x07e095624504536cULL, 0x8d70c431ac02a736ULL, 0xc83862965601dd1bULL, 0x641c314b2b8ee083ULL,
};

static const uint64_t C[12][8] = {
  {
    0xdd806559f2a64507ULL, 0x05767436cc744d23ULL, 0xa2422a08a460d315ULL, 0x4b7ce09192676901ULL,
    0x714eb88d7585c4fcULL, 0x2f6a76432e45d016ULL, 0xebcb2f81c0657c1fULL, 0xb1085bda1ecadae9ULL,
  },
  {
    0xe679047021b19bb7ULL, 0x55dda21bd7cbcd56ULL, 0x5cb561c2db0aa7caULL, 0x9ab5176b12d69958ULL,
    0x61d55e0f16b50131ULL, 0xf3feea720a232b98ULL, 0x4fe39d460f70b5d7ULL, 0x6fa3b58aa99d2f1aULL,
  },
  {
    0x991e96f50aba0ab2ULL, 0xc2b6f443867adb31ULL, 0xc1c93a376062db09ULL, 0xd3e20fe490359eb1ULL,
    0xf2ea7514b1297b7bULL, 0x06f15e5f529c1f8bULL, 0x0a39fc286a3d8435ULL, 0xf574dcac2bce2fc7ULL,
  },
  {
    0x220cbebc84e3d12eULL, 0x3453eaa193e837f1ULL, 0xd8b71333935203beULL, 0xa9d72c82ed03d675ULL,
    0x9d721cad685e353fULL, 0x488e857e335c3c7dULL, 0xf948e1a05d71e4ddULL, 0xef1fdfb3e81566d2ULL,
  },
  {
    0x601758fd7c6cfe57ULL, 0x7a56a27ea9ea63f5ULL, 0xdfff00b723271a16ULL, 0xbfcd1747253af5a3ULL,
    0x359e35d7800fffbdULL, 0x7f151c1f1686104aULL, 0x9a3f410c6ca92363ULL, 0x4bea6bacad474799ULL,
  },
  {
    0xfa68407a46647d6eULL, 0xbf71c57236904f35ULL, 0x0af21f66c2bec6b6ULL, 0xcffaa6b71c9ab7b4ULL,
    0x187f9ab49af08ec6ULL, 0x2d66c4f95142a46cULL, 0x6fa4c33b7a3039c0ULL, 0xae4faeae1d3ad3d9ULL,
  },
  {
    0x8886564d3a14d493ULL, 0x3517454ca23c4af3ULL, 0x06476983284a0504ULL, 0x0992abc52d822c37ULL,
    0xd3473e33197a93c9ULL, 0x399ec6c7e6bf87c9ULL, 0x51ac86febf240954ULL, 0xf4c70e16eeaac5ecULL,
  },
  {
    0xa47f0dd4bf02e71eULL, 0x36acc2355951a8d9ULL, 0x69d18d2bd1a5c42fULL, 0xf4892bcb929b0690ULL,
    0x89b4443b4ddbc49aULL, 0x4eb7f8719c36de1eULL, 0x03e7aa020c6e4141ULL, 0x9b1f5b424d93c9a7ULL,
  },
  {
    0x7261445183235adbULL, 0x0e38dc92cb1f2a60ULL, 0x7b2b8a9aa6079c54ULL, 0x800a440bdbb2ceb1ULL,
    0x3cd955b7e00d0984ULL, 0x3a7d3a1b25894224ULL, 0x944c9ad8ec165fdeULL, 0x378f5a541631229bULL,
  },
  {
    0x74b4c7fb98459cedULL, 0x3698fad1153bb6c3ULL, 0x7a1e6c303b7652f4ULL, 0x9fe76702af69334bULL,
    0x1fffe18a1b336103ULL, 0x8941e71cff8a78dbULL, 0x382ae548b2e4f3f3ULL, 0xabbedea680056f52ULL,
  },
  {
    0x6bcaa4cd81f32d1bULL, 0xdea2594ac06fd85dULL, 0xefbacd1d7d476e98ULL, 0x8a1d71efea48b9caULL,
    0x2001802114846679ULL, 0xd8fa6bbbebab0761ULL, 0x3002c6cd635afe94ULL, 0x7bcd9ed0efc889fbULL,
  },
  {
    0x48bc924af11bd720ULL, 0xfaf417d5d9b21b99ULL, 0xe71da4aa88e12852ULL, 0x5d80ef9d1891cc86ULL,
    0xf82012d430219f9bULL, 0xcda43c32bcdf1d77ULL, 0xd21380b00449b17aULL, 0x378ee767f11631baULL,
  },
};

/* l(w) = XOR of A[63 - j] over the set bits j of w */
static uint64_t l_transform(uint64_t w) {
  uint64_t r = 0;
  for (int j = 0; j < 64; j++)
    if ((w >> j) & 1) r ^= A[63 - j];
  return r;
}

static void print_u64(const uint64_t *v, int n, const char *indent) {
  for (int i = 0; i < n; i++)
    printf("%s0x%016llxULL,", (i % 4) ? " " : indent, (unsigned long long)v[i]);
  printf("\n");
}

int main(void) {
  printf("/* Generated by tools/gen_streebog.c -- do not edit. */\n");
  printf("#ifndef STREEBOG_TABLES_H\n#define STREEBOG_TABLES_H\n\n#include <stdint.h>\n\n");

  printf("/* Round constants C_1..C_12 */\n");
  printf("static const uint64_t streebog_C[12][8] = {\n");
  for (int i = 0; i < 12; i++) {
    printf("  {");
    print_u64(C[i], 8, "\n    ");
    printf("  },\n");
  }
  printf("};\n\n");

  printf("#ifdef STREEBOG_SMALL\n\n");
  printf("/* Matrix A of the linear transform l; A[0] multiplies the MSB */\n");
  printf("static const uint64_t streebog_A[64] = {");
  print_u64(A, 64, "\n  ");
  printf("};\n\n");
  printf("static const uint8_t streebog_pi[256] = {");
  for (int i = 0; i < 256; i++)
    printf("%s0x%02x,", (i % 16) ? " " : "\n  ", kuz_pi[i]);
  printf("\n};\n\n");

  printf("#else /* !STREEBOG_SMALL */\n\n");
  printf("/* Ax[k][b] = l(Pi[b] << 8k): S, P and L combined */\n");
  printf("static const uint64_t streebog_Ax[8][256] = {\n");
  for (int k = 0; k < 8; k++) {
    uint64_t row[256];
    for (int b = 0; b < 256; b++)
      row[b] = l_transform((uint64_t)kuz_pi[b] << (8 * k));
    printf("  {");
    print_u64(row, 256, "\n    ");
    printf("  },\n");
  }
  printf("};\n\n#endif /* STREEBOG_SMALL */\n\n#endif /* STREEBOG_TABLES_H */\n");
  return 0;
}
