// SPDX-License-Identifier: BSD-3-Clause
// SM3 adaptation: Copyright (c) 2026, Gang Liang, ACE-LAB, Shanghai University

//  sm3.c
//  SM3 Hash Function Implementation (GB/T 32905-2016)

#include "sm3.h"
#include "plat_local.h"
#include <string.h>

//  SM3 Boolean functions (rounds 0-15)
#define FF0(x, y, z) ((x) ^ (y) ^ (z))
#define GG0(x, y, z) ((x) ^ (y) ^ (z))

//  SM3 Boolean functions (rounds 16-63)
#define FF1(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define GG1(x, y, z) (((x) & (y)) | (~(x) & (z)))

//  SM3 compression function step
#define STEP_SM3_R(a, b, c, d, e, f, g, h, w1, w2, k, i)    {   \
    uint32_t ss1 = rol32(rol32(a, 12) + e + rol32(k, (i) & 31), 7);    \
    uint32_t ss2 = ss1 ^ rol32(a, 12);                          \
    uint32_t tt1, tt2;                                          \
    if ((i) < 16) {                                             \
        tt1 = FF0(a, b, c) + d + ss2 + (w2);                    \
        tt2 = GG0(e, f, g) + h + ss1 + (w1);                    \
    } else {                                                    \
        tt1 = FF1(a, b, c) + d + ss2 + (w2);                    \
        tt2 = GG1(e, f, g) + h + ss1 + (w1);                    \
    }                                                           \
    d = c;                                                      \
    c = rol32(b, 9);                                            \
    b = a;                                                      \
    a = tt1;                                                    \
    h = g;                                                      \
    g = rol32(f, 19);                                           \
    f = e;                                                      \
    e = sm3_p0(tt2);                                            }

//  SM3 message schedule step
#define STEP_SM3_K(w0, w1, w7, w9, w10, w13)    {               \
    w0 = sm3_p1((w0) ^ (w7) ^ rol32((w13), 15)) ^               \
         rol32((w1), 7) ^ (w10);                                }

void sm3_compress(void *v)
{
    const uint32_t T0 = 0x79CC4519;
    const uint32_t T1 = 0x7A879D8A;
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t W[68];
    uint32_t Wp[64];
    uint32_t *sp = (uint32_t *) v;
    const uint32_t *mp = sp + 8;

    A = rev8_be32(sp[0]);
    B = rev8_be32(sp[1]);
    C = rev8_be32(sp[2]);
    D = rev8_be32(sp[3]);
    E = rev8_be32(sp[4]);
    F = rev8_be32(sp[5]);
    G = rev8_be32(sp[6]);
    H = rev8_be32(sp[7]);

    for (int i = 0; i < 16; i++) {
        W[i] = rev8_be32(mp[i]);
    }
    for (int j = 16; j < 68; j++) {
        uint32_t x = W[j - 16] ^ W[j - 9] ^ rol32(W[j - 3], 15);
        W[j] = sm3_p1(x) ^ rol32(W[j - 13], 7) ^ W[j - 6];
    }
    for (int j = 0; j < 64; j++) {
        Wp[j] = W[j] ^ W[j + 4];
    }

    for (int j = 0; j < 64; j++) {
        uint32_t Tj = (j < 16) ? T0 : T1;
        uint32_t SS1 = rol32(rol32(A, 12) + E + rol32(Tj, j & 31), 7);
        uint32_t SS2 = SS1 ^ rol32(A, 12);
        uint32_t TT1, TT2;
        if (j < 16) {
            TT1 = (A ^ B ^ C) + D + SS2 + Wp[j];
            TT2 = (E ^ F ^ G) + H + SS1 + W[j];
        } else {
            TT1 = ((A & B) | (A & C) | (B & C)) + D + SS2 + Wp[j];
            TT2 = ((E & F) | ((~E) & G)) + H + SS1 + W[j];
        }
        D = C;
        C = rol32(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = rol32(F, 19);
        F = E;
        E = sm3_p0(TT2);
    }

    uint32_t s0 = rev8_be32(sp[0]);
    uint32_t s1 = rev8_be32(sp[1]);
    uint32_t s2 = rev8_be32(sp[2]);
    uint32_t s3 = rev8_be32(sp[3]);
    uint32_t s4 = rev8_be32(sp[4]);
    uint32_t s5 = rev8_be32(sp[5]);
    uint32_t s6 = rev8_be32(sp[6]);
    uint32_t s7 = rev8_be32(sp[7]);

    sp[0] = rev8_be32(s0 ^ A);
    sp[1] = rev8_be32(s1 ^ B);
    sp[2] = rev8_be32(s2 ^ C);
    sp[3] = rev8_be32(s3 ^ D);
    sp[4] = rev8_be32(s4 ^ E);
    sp[5] = rev8_be32(s5 ^ F);
    sp[6] = rev8_be32(s6 ^ G);
    sp[7] = rev8_be32(s7 ^ H);
}
//  Initialize SM3 context

static void sm3_init_h0(sm3_t *sm3, const uint8_t *h0)
{
    memcpy(sm3->s, h0, 32);
    sm3->i = 0;
    sm3->len = 0;
}

void sm3_init(sm3_t *sm3)
{
    //  SM3 initial values (IV)
    const uint8_t sm3_h0[32] = {
        0x73, 0x80, 0x16, 0x6F, 0x49, 0x14, 0xB2, 0xB9,
        0x17, 0x24, 0x42, 0xD7, 0xDA, 0x8A, 0x06, 0x00,
        0xA9, 0x6F, 0x30, 0xBC, 0x16, 0x31, 0x38, 0xAA,
        0xE3, 0x8D, 0xEE, 0x4D, 0xB0, 0xFB, 0x0E, 0x4E
    };

    sm3_init_h0(sm3, sm3_h0);
}

void sm3_copy(sm3_t *dst, const sm3_t *src)
{
    dst->i   = src->i;
    dst->len = src->len;
    memcpy(dst->s, src->s, 32 + src->i);
}

//  SM3 process input

void sm3_update(sm3_t *sm3, const uint8_t *m, size_t mlen)
{
    size_t l;
    uint8_t *mp = (uint8_t *) &sm3->s[8];

    sm3->len += mlen;
    l = 64 - sm3->i;

    if (mlen < l) {
        memcpy(mp + sm3->i, m, mlen);
        sm3->i += mlen;
        return;
    }
    if (sm3->i > 0) {
        memcpy(mp + sm3->i, m, l);
        sm3_compress(sm3->s);
        mlen -= l;
        m += l;
        sm3->i = 0;
    }
    while (mlen >= 64) {
        memcpy(mp, m, 64);
        sm3_compress(sm3->s);
        mlen -= 64;
        m += 64;
    }
    memcpy(mp, m, mlen);
    sm3->i = mlen;
}

//  Perform final padding

void sm3_final_pad(sm3_t *sm3)
{
    uint8_t *mp = (uint8_t *) &sm3->s[8];
    uint64_t x;
    size_t i;

    i = sm3->i;  //  last data block
    mp[i++] = 0x80;
    if (i > 56) {
        memset(mp + i, 0x00, 64 - i);
        sm3_compress(sm3->s);
        i = 0;
    }
    memset(mp + i, 0x00, 64 - i);  //  clear rest

    x = ((uint64_t) sm3->len) << 3;  //  process length in bits
    i = 64;
    while (x > 0) {
        mp[--i] = x & 0xFF;
        x >>= 8;
    }
}

void sm3_final_len(sm3_t *sm3, uint8_t *h, size_t hlen)
{
    sm3_final_pad(sm3);
    sm3_compress(sm3->s);
    
    if (hlen >= 32) {
        memcpy(h, sm3->s, 32);
    } else {
        memcpy(h, sm3->s, hlen);
    }
}

//  Produce hash output

void sm3_final(sm3_t *sm3, uint8_t *h)
{
    sm3_final_pad(sm3);
    sm3_compress(sm3->s);

    memcpy(h, sm3->s, 32);
}

//  SM3 public single-call interface

void sm3(uint8_t *h, const void *m, size_t mlen)
{
    sm3_t sm3;

    sm3_init(&sm3);
    sm3_update(&sm3, m, mlen);
    sm3_final(&sm3, h);
}
