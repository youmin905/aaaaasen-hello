#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x03080000
#include <Python.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#else
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/proc.h>
#include <signal.h>
#else
#include <fcntl.h>
#endif
#endif
#include "payload.h"

#define OP_HALT 0x00
#define OP_PRINT 0x01
#define OP_RET 0x02

static void mypkg_wipe(void *p, size_t n) {
#ifdef _WIN32
    if (p && n) SecureZeroMemory(p, n);
#else
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
#endif
}
static int mypkg_ct_eq(const unsigned char *a, const unsigned char *b, size_t n) {
    unsigned char acc = 0;
    size_t i;
    for (i = 0; i < n; i++) acc |= (unsigned char)(a[i] ^ b[i]);
    return acc == 0;
}
static int mypkg_opaque_true(void) {
    volatile unsigned v = 0x9e3779b9u, w = 0x7f4a7c15u;
    return ((v ^ w) | (v + w)) != 0u;
}
static void mypkg_dec(unsigned char *out, const unsigned char *enc, size_t n, unsigned char k) {
    size_t i;
    for (i = 0; i < n; i++) out[i] = (unsigned char)(enc[i] ^ (unsigned char)(k + (unsigned char)(i * 13u)));
}

/* ---- native/src/crypto.c ---- */


static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t sub_word(uint32_t w) {
    return ((uint32_t)SBOX[(w >> 24) & 0xff] << 24) |
           ((uint32_t)SBOX[(w >> 16) & 0xff] << 16) |
           ((uint32_t)SBOX[(w >> 8) & 0xff] << 8) |
           ((uint32_t)SBOX[w & 0xff]);
}

static uint32_t rot_word(uint32_t w) {
    return (w << 8) | (w >> 24);
}

static void expand_key(const uint8_t key[32], uint8_t rk[240]) {
    uint32_t w[60];
    int i;
    for (i = 0; i < 8; i++) {
        w[i] = load_be32(key + 4 * i);
    }
    for (i = 8; i < 60; i++) {
        uint32_t temp = w[i - 1];
        if (i % 8 == 0) {
            static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
            temp = sub_word(rot_word(temp)) ^ ((uint32_t)rcon[i / 8 - 1] << 24);
        } else if (i % 8 == 4) {
            temp = sub_word(temp);
        }
        w[i] = w[i - 8] ^ temp;
    }
    for (i = 0; i < 60; i++) {
        store_be32(rk + 4 * i, w[i]);
    }
    mypkg_wipe(w, sizeof w);
}

static void add_round_key(uint8_t s[16], const uint8_t *rk) {
    int i;
    for (i = 0; i < 16; i++) {
        s[i] ^= rk[i];
    }
}

static void sub_bytes(uint8_t s[16]) {
    int i;
    for (i = 0; i < 16; i++) {
        s[i] = SBOX[s[i]];
    }
}

static void shift_rows(uint8_t s[16]) {
    uint8_t t;
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void mix_columns(uint8_t s[16]) {
    int c;
    for (c = 0; c < 4; c++) {
        uint8_t *col = s + 4 * c;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        uint8_t u = a0;
        col[0] ^= t ^ xtime((uint8_t)(a0 ^ a1));
        col[1] ^= t ^ xtime((uint8_t)(a1 ^ a2));
        col[2] ^= t ^ xtime((uint8_t)(a2 ^ a3));
        col[3] ^= t ^ xtime((uint8_t)(a3 ^ u));
    }
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    int r;
    memcpy(s, in, 16);
    add_round_key(s, rk);
    for (r = 1; r < 14; r++) {
        sub_bytes(s);
        shift_rows(s);
        mix_columns(s);
        add_round_key(s, rk + 16 * r);
    }
    sub_bytes(s);
    shift_rows(s);
    add_round_key(s, rk + 16 * 14);
    memcpy(out, s, 16);
    mypkg_wipe(s, sizeof s);
}

static void inc32(uint8_t ctr[16]) {
    uint32_t n = load_be32(ctr + 12) + 1u;
    store_be32(ctr + 12, n);
}

static void gcm_gmult(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16];
    uint8_t v[16];
    int i;
    memset(z, 0, 16);
    memcpy(v, h, 16);
    for (i = 0; i < 128; i++) {
        if (x[i / 8] & (uint8_t)(1u << (7 - (i % 8)))) {
            int j;
            for (j = 0; j < 16; j++) {
                z[j] ^= v[j];
            }
        }
        {
            int lsb = v[15] & 1;
            int j;
            for (j = 15; j > 0; j--) {
                v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
            }
            v[0] = (uint8_t)(v[0] >> 1);
            if (lsb) {
                v[0] ^= 0xe1u;
            }
        }
    }
    memcpy(x, z, 16);
}

static void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *data, size_t n) {
    uint8_t block[16];
    size_t off = 0;
    while (off < n) {
        size_t take = n - off;
        int i;
        if (take > 16) {
            take = 16;
        }
        memset(block, 0, 16);
        memcpy(block, data + off, take);
        for (i = 0; i < 16; i++) {
            y[i] ^= block[i];
        }
        gcm_gmult(y, h);
        off += take;
    }
}

int mypkg_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t tag[16],
    uint8_t *pt)
{
    uint8_t rk[240];
    uint8_t h[16], j0[16], ej0[16], ctr[16], ks[16], y[16], tcalc[16], lens[16];
    size_t off;
    int ok;

    expand_key(key, rk);
    memset(h, 0, 16);
    aes256_encrypt_block(rk, h, h);

    memset(j0, 0, 16);
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    aes256_encrypt_block(rk, j0, ej0);

    memcpy(ctr, j0, 16);
    inc32(ctr);
    off = 0;
    while (off < ct_len) {
        size_t take = ct_len - off;
        size_t i;
        if (take > 16) {
            take = 16;
        }
        aes256_encrypt_block(rk, ctr, ks);
        for (i = 0; i < take; i++) {
            pt[off + i] = (uint8_t)(ct[off + i] ^ ks[i]);
        }
        inc32(ctr);
        off += take;
    }

    memset(y, 0, 16);
    if (aad && aad_len) {
        ghash_update(y, h, aad, aad_len);
    }
    ghash_update(y, h, ct, ct_len);
    memset(lens, 0, 16);
    {
        uint64_t aad_bits = (uint64_t)aad_len * 8ull;
        uint64_t ct_bits = (uint64_t)ct_len * 8ull;
        store_be32(lens + 0, (uint32_t)(aad_bits >> 32));
        store_be32(lens + 4, (uint32_t)aad_bits);
        store_be32(lens + 8, (uint32_t)(ct_bits >> 32));
        store_be32(lens + 12, (uint32_t)ct_bits);
    }
    ghash_update(y, h, lens, 16);
    {
        int i;
        for (i = 0; i < 16; i++) {
            tcalc[i] = (uint8_t)(y[i] ^ ej0[i]);
        }
    }
    ok = mypkg_ct_eq(tcalc, tag, 16);
    mypkg_wipe(rk, sizeof rk);
    mypkg_wipe(h, sizeof h);
    mypkg_wipe(j0, sizeof j0);
    mypkg_wipe(ej0, sizeof ej0);
    mypkg_wipe(ctr, sizeof ctr);
    mypkg_wipe(ks, sizeof ks);
    mypkg_wipe(y, sizeof y);
    mypkg_wipe(tcalc, sizeof tcalc);
    if (!ok) {
        mypkg_wipe(pt, ct_len);
        return -1;
    }
    return 0;
}

/* SHA-256 */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t rotr(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

void mypkg_sha256(const uint8_t *data, size_t n, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uint8_t buf[128];
    size_t i, remaining = n;
    const uint8_t *p = data;
    uint64_t bitlen = (uint64_t)n * 8ull;

    while (remaining >= 64) {
        uint32_t w[64], a, b, c, d, e, f, g, hh;
        int t;
        for (t = 0; t < 16; t++) {
            w[t] = load_be32(p + 4 * t);
        }
        for (t = 16; t < 64; t++) {
            uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
            uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        a = h[0]; b = h[1]; c = h[2]; d = h[3];
        e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (t = 0; t < 64; t++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K256[t] + w[t];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        p += 64;
        remaining -= 64;
    }

    memcpy(buf, p, remaining);
    buf[remaining] = 0x80;
    if (remaining + 1 + 8 <= 64) {
        memset(buf + remaining + 1, 0, 64 - remaining - 1 - 8);
        store_be32(buf + 56, (uint32_t)(bitlen >> 32));
        store_be32(buf + 60, (uint32_t)bitlen);
        {
            uint32_t w[64], a, b, c, d, e, f, g, hh;
            int t;
            for (t = 0; t < 16; t++) w[t] = load_be32(buf + 4 * t);
            for (t = 16; t < 64; t++) {
                uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
                uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }
            a = h[0]; b = h[1]; c = h[2]; d = h[3];
            e = h[4]; f = h[5]; g = h[6]; hh = h[7];
            for (t = 0; t < 64; t++) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t temp1 = hh + S1 + ch + K256[t] + w[t];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = S0 + maj;
                hh = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
    } else {
        memset(buf + remaining + 1, 0, 128 - remaining - 1 - 8);
        store_be32(buf + 120, (uint32_t)(bitlen >> 32));
        store_be32(buf + 124, (uint32_t)bitlen);
        for (i = 0; i < 2; i++) {
            uint32_t w[64], a, b, c, d, e, f, g, hh;
            int t;
            uint8_t *blk = buf + 64 * i;
            for (t = 0; t < 16; t++) w[t] = load_be32(blk + 4 * t);
            for (t = 16; t < 64; t++) {
                uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
                uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }
            a = h[0]; b = h[1]; c = h[2]; d = h[3];
            e = h[4]; f = h[5]; g = h[6]; hh = h[7];
            for (t = 0; t < 64; t++) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t temp1 = hh + S1 + ch + K256[t] + w[t];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = S0 + maj;
                hh = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
    }
    for (i = 0; i < 8; i++) {
        store_be32(out + 4 * i, h[i]);
    }
    mypkg_wipe(buf, sizeof buf);
    mypkg_wipe(h, sizeof h);
}

void mypkg_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *data, size_t n, uint8_t out[32]) {
    uint8_t kpad[64];
    uint8_t khash[32];
    uint8_t inner[32];
    uint8_t tmp[64 + 32];
    const uint8_t *k = key;
    size_t i;
    if (klen > 64) {
        mypkg_sha256(key, klen, khash);
        k = khash;
        klen = 32;
    }
    memset(kpad, 0, 64);
    memcpy(kpad, k, klen);
    for (i = 0; i < 64; i++) {
        kpad[i] ^= 0x36;
    }
    {
        size_t inner_len = 64 + n;
        uint8_t *ibuf = (uint8_t *)malloc(inner_len ? inner_len : 1);
        if (!ibuf) {
            mypkg_wipe(kpad, sizeof kpad);
            return;
        }
        memcpy(ibuf, kpad, 64);
        if (n) {
            memcpy(ibuf + 64, data, n);
        }
        mypkg_sha256(ibuf, inner_len, inner);
        mypkg_wipe(ibuf, inner_len);
        free(ibuf);
    }
    for (i = 0; i < 64; i++) {
        kpad[i] ^= (uint8_t)(0x36 ^ 0x5c);
    }
    memcpy(tmp, kpad, 64);
    memcpy(tmp + 64, inner, 32);
    mypkg_sha256(tmp, 96, out);
    mypkg_wipe(kpad, sizeof kpad);
    mypkg_wipe(khash, sizeof khash);
    mypkg_wipe(inner, sizeof inner);
    mypkg_wipe(tmp, sizeof tmp);
}

/* ---- native/src/antidebug.c ---- */


#ifdef _WIN32
#else
#ifdef __APPLE__
#else
#endif
#endif

static int env_allows_debug(void) {
    const char *e = getenv("MYPKG_ALLOW_DEBUG");
    return e && e[0] && e[0] != '0';
}

#ifdef _WIN32
static int win_debugger(void) {
    BOOL remote = FALSE;
    if (IsDebuggerPresent()) {
        return 1;
    }
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) {
        return 1;
    }
    {
        HMODULE mods[] = {
            GetModuleHandleA("frida-agent.dll"),
            GetModuleHandleA("frida-winjector.dll"),
            GetModuleHandleA("winfrida.dll"),
        };
        size_t i;
        for (i = 0; i < sizeof mods / sizeof mods[0]; i++) {
            if (mods[i]) {
                return 1;
            }
        }
    }
    return 0;
}
#elif defined(__APPLE__)
static int mac_debugger(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        if (info.kp_proc.p_flag & P_TRACED) {
            return 1;
        }
    }
    return 0;
}
#else
static int linux_tracer(void) {
    char line[256];
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) {
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            int pid = atoi(line + 10);
            fclose(f);
            return pid != 0;
        }
    }
    fclose(f);
    return 0;
}

static int linux_maps_hostile(void) {
    char line[512];
    FILE *f = fopen("/proc/self/maps", "r");
    /* "frida" xor-encoded at runtime via decode_hit */
    static const unsigned char e_frida[] = {0x31,0x2b,0x3e,0x37,0x36}; /* filled below dynamically */
    if (!f) {
        return 0;
    }
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "frida") || strstr(line, "libgum") || strstr(line, "linjector")) {
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    (void)e_frida;
    return 0;
}
#endif

int mypkg_environment_hostile(void) {
    volatile int gate = 0;
    if (env_allows_debug()) {
        return 0;
    }
    if (!mypkg_opaque_true()) {
        return 1;
    }
#ifdef _WIN32
    gate |= win_debugger();
#elif defined(__APPLE__)
    gate |= mac_debugger();
#else
    gate |= linux_tracer();
    gate |= linux_maps_hostile();
#endif
    {
        char *p = getenv("FRIDA_TRACE");
        if (p && p[0]) {
            gate = 1;
        }
    }
    return gate != 0;
}

/* ---- native/src/integrity.c ---- */



int mypkg_verify_payload(const uint8_t key[32], const uint8_t *blob, size_t blob_len) {
    uint8_t integ_key[32];
    uint8_t mac[32];
    uint8_t expect[32];
    int ok;
    uint8_t mix[32 + 4];

    memcpy(mix, key, 32);
    {
        unsigned char lab[4];
        static const unsigned char enc[4] = {0xca, 0xde, 0xc9, 0xad};
        mypkg_dec(lab, enc, 4, 0xA3);
        memcpy(mix + 32, lab, 4);
        mypkg_wipe(lab, sizeof lab);
    }
    mypkg_sha256(mix, 36, integ_key);
    mypkg_hmac_sha256(integ_key, 32, blob, blob_len, mac);
    memcpy(expect, INTEGRITY_HMAC, 32);
    ok = mypkg_ct_eq(mac, expect, 32) & mypkg_opaque_true();
    mypkg_wipe(integ_key, sizeof integ_key);
    mypkg_wipe(mac, sizeof mac);
    mypkg_wipe(expect, sizeof expect);
    mypkg_wipe(mix, sizeof mix);
    return ok ? 0 : -1;
}

/* ---- native/src/vm.c ---- */


typedef struct {
    const uint8_t *code;
    size_t len;
    size_t ip;
    int err;
    int done;
} VM;

static uint8_t fetch8(VM *m) {
    if (m->ip >= m->len) {
        m->err = 1;
        return 0;
    }
    return m->code[m->ip++];
}

static uint16_t fetch_u16(VM *m) {
    uint16_t lo = fetch8(m);
    uint16_t hi = fetch8(m);
    return (uint16_t)(lo | (hi << 8));
}

static int parse_header(
    const uint8_t *image,
    size_t image_len,
    int func_id,
    size_t *entry,
    size_t *code_off,
    size_t *code_len)
{
    size_t nfunc, i, table, prefix;
    uint16_t ver;
    if (image_len < 8 || memcmp(image, "PKVM", 4) != 0) {
        return -1;
    }
    ver = (uint16_t)(image[4] | (image[5] << 8));
    nfunc = (size_t)(image[6] | (image[7] << 8));
    if (ver != 1) {
        return -1;
    }
    table = 8;
    prefix = 8 + 8 * nfunc + 4;
    if (image_len < prefix) {
        return -1;
    }
    *code_len = (size_t)(image[8 + 8 * nfunc] | (image[8 + 8 * nfunc + 1] << 8) |
                         (image[8 + 8 * nfunc + 2] << 16) | (image[8 + 8 * nfunc + 3] << 24));
    *code_off = prefix;
    if (prefix + *code_len > image_len) {
        return -1;
    }
    for (i = 0; i < nfunc; i++) {
        const uint8_t *row = image + table + 8 * i;
        uint16_t fid = (uint16_t)(row[0] | (row[1] << 8));
        uint32_t ent = (uint32_t)(row[4] | (row[5] << 8) | (row[6] << 16) | (row[7] << 24));
        if (fid == (uint16_t)func_id) {
            if (ent < prefix || ent >= prefix + *code_len) {
                return -1;
            }
            *entry = (size_t)(ent - prefix);
            return 0;
        }
    }
    return -1;
}

int vm_exec(const uint8_t *image, size_t image_len, int func_id) {
    VM m;
    size_t entry = 0, code_off = 0, code_len = 0;
    uint32_t state;

    if (parse_header(image, image_len, func_id, &entry, &code_off, &code_len) != 0) {
        return -1;
    }
    memset(&m, 0, sizeof m);
    m.code = image + code_off;
    m.len = code_len;
    m.ip = entry;

    state = 0x51u;
    while (!m.done && !m.err && mypkg_opaque_true()) {
        uint8_t op;
        switch (state) {
        case 0x51u:
            op = fetch8(&m);
            if (m.err) {
                break;
            }
            state = 0x100u + (uint32_t)op;
            continue;
        case 0x100u + OP_HALT:
            m.done = 1;
            break;
        case 0x100u + OP_PRINT: {
            uint16_t n = fetch_u16(&m);
            if (m.ip + n > m.len) {
                m.err = 1;
                break;
            }
            fwrite(m.code + m.ip, 1, n, stdout);
            fputc('\n', stdout);
            fflush(stdout);
            m.ip += n;
            state = 0x51u;
            continue;
        }
        case 0x100u + OP_RET:
            m.done = 1;
            break;
        default:
            m.err = 1;
            break;
        }
        if (!m.done && !m.err) {
            state = 0x51u;
        }
    }
    if (m.err || !m.done) {
        return -1;
    }
    return 0;
}

/* ---- native/src/loader.c ---- */



static void kdf_label(unsigned char out[12]) {
    static const unsigned char enc[12] = {
        0xce, 0xc9, 0xcd, 0xa1, 0xb0, 0xc9, 0x9a, 0x9a, 0x6d, 0x35, 0x53, 0x03
    };
    mypkg_dec(out, enc, 12, 0xA3);
}

static void aad_label(unsigned char out[12]) {
    static const unsigned char enc[12] = {
        0xce, 0xc9, 0xcd, 0xa1, 0xb0, 0xc9, 0x90, 0x9f, 0x6f, 0x35, 0x53, 0x03
    };
    mypkg_dec(out, enc, 12, 0xA3);
}

static void xor_copy(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        out[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

static int reconstruct_key(uint8_t aes_key[32], uint64_t *wtm64) {
    uint8_t plain[32];
    uint8_t wtm[16];
    uint8_t buf[60];
    unsigned st = 1u;
    while (st && mypkg_opaque_true()) {
        switch (st) {
        case 1u:
            xor_copy(plain, KEY_ENC, KEY_MASK, 32);
            st = 2u;
            break;
        case 2u:
            xor_copy(wtm, WATERMARK_ENC, WATERMARK_MASK, 16);
            st = 3u;
            break;
        case 3u:
            kdf_label(buf);
            memcpy(buf + 12, plain, 32);
            memcpy(buf + 44, wtm, 16);
            mypkg_sha256(buf, 60, aes_key);
            {
                int i;
                uint64_t w = 0;
                for (i = 0; i < 8; i++) {
                    w |= (uint64_t)wtm[i] << (8 * i);
                }
                *wtm64 = w;
            }
            st = 0u;
            break;
        default:
            st = 0u;
            break;
        }
    }
    mypkg_wipe(plain, sizeof plain);
    mypkg_wipe(wtm, sizeof wtm);
    mypkg_wipe(buf, sizeof buf);
    return 0;
}

static uint8_t *decrypt_image(size_t *out_len, uint64_t *wtm64) {
    uint8_t key[32];
    uint8_t *pt;
    size_t ct_len;
    const uint8_t *nonce;
    const uint8_t *ct;
    const uint8_t *tag;
    unsigned char aad[12];

    if (mypkg_environment_hostile()) {
        return NULL;
    }
    if (PAYLOAD_BLOB_LEN < 12 + 16) {
        return NULL;
    }
    reconstruct_key(key, wtm64);
    if (mypkg_verify_payload(key, PAYLOAD_BLOB, PAYLOAD_BLOB_LEN) != 0) {
        mypkg_wipe(key, sizeof key);
        return NULL;
    }
    nonce = PAYLOAD_BLOB;
    tag = PAYLOAD_BLOB + PAYLOAD_BLOB_LEN - 16;
    ct = PAYLOAD_BLOB + 12;
    ct_len = (size_t)PAYLOAD_BLOB_LEN - 12u - 16u;
    pt = (uint8_t *)malloc(ct_len ? ct_len : 1);
    if (!pt) {
        mypkg_wipe(key, sizeof key);
        return NULL;
    }
    aad_label(aad);
    if (mypkg_aes256_gcm_decrypt(key, nonce, aad, 12, ct, ct_len, tag, pt) != 0) {
        mypkg_wipe(pt, ct_len);
        free(pt);
        mypkg_wipe(key, sizeof key);
        mypkg_wipe(aad, sizeof aad);
        return NULL;
    }
    mypkg_wipe(aad, sizeof aad);
    mypkg_wipe(key, sizeof key);
    *out_len = ct_len;
    return pt;
}

static int run_hello(void) {
    size_t ilen = 0;
    uint64_t wtm = 0;
    uint8_t *image = decrypt_image(&ilen, &wtm);
    int rc;
    (void)wtm;
    if (!image) {
        return -1;
    }
    rc = vm_exec(image, ilen, 1);
    mypkg_wipe(image, ilen);
    free(image);
    return rc;
}

int loader_run_hello(void) {
    return run_hello();
}

const char *loader_build_id(void) {
    return MYPKG_BUILD_ID;
}

/* ---- native/src/core_module.c ---- */


static void set_init_error(void) {
    static const unsigned char enc[] = {
        0x33, 0x34, 0x33, 0x2e, 0x7a, 0x3c, 0x3b, 0x33, 0x36, 0x3f, 0x3e
    };
    char buf[12];
    size_t i;
    for (i = 0; i < sizeof enc; i++) {
        buf[i] = (char)(enc[i] ^ 0x5Au);
    }
    buf[sizeof enc] = 0;
    PyErr_SetString(PyExc_RuntimeError, buf);
    mypkg_wipe(buf, sizeof buf);
}

static PyObject *py_hello(PyObject *self, PyObject *args) {
    (void)self;
    (void)args;
    if (loader_run_hello() != 0) {
        set_init_error();
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *py_build_id(PyObject *self, PyObject *args) {
    (void)self;
    (void)args;
    return PyUnicode_FromString(loader_build_id());
}

static PyMethodDef Methods[] = {
    {"hello", py_hello, METH_NOARGS, NULL},
    {"build_id", py_build_id, METH_NOARGS, NULL},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT,
    "mypkg",
    NULL,
    -1,
    Methods
};

PyMODINIT_FUNC PyInit_mypkg(void) {
    return PyModule_Create(&moduledef);
}
