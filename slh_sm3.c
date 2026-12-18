// SPDX-License-Identifier: BSD-3-Clause
// SM3 adaptation: Copyright (c) 2026, Gang Liang, ACE-LAB, Shanghai University

//  slh_sm3.c
//  Markku-Juhani O. Saarinen <mjos@iki.fi>.  See LICENSE.

//  SPHINCS+-SM3: hash bindings for all six research parameter sets.

#include "plat_local.h"
#include "sm3.h"
#include "slh_ctx.h"
#include "slh_adrs.h"
#include <string.h>

//  Hmsg(R, PK.seed, PK.root, M) = MGF1-SM3(R || PK.seed || SM3(R ||PK.seed || PK.root || M), m)

static void sm3_h_msg( slh_ctx_t *ctx, uint8_t *h,
                            const uint8_t *r, const uint8_t *m, size_t m_sz)
{
    sm3_t sm3_ctx;
    uint8_t mgf[2 * SLH_MAX_N + 32 + 4];
    size_t  n = ctx->prm->n;

    //  MGF1-SM3 uses exactly 2*n + 32 seed bytes and a big-endian 32-bit counter.
    memcpy(mgf, r, n);
    memcpy(mgf + n, ctx->pk_seed, n);

    //  SM3(R || PK.seed || PK.root || M)
    sm3_init(&sm3_ctx);
    sm3_update(&sm3_ctx, r, n);
    sm3_update(&sm3_ctx, ctx->pk_seed, n);
    sm3_update(&sm3_ctx, ctx->pk_root, n);
    sm3_update(&sm3_ctx, m, m_sz);
    sm3_final(&sm3_ctx, mgf + 2 * n);

    size_t mgf_sz = 2 * n + 32 + 4;
    uint8_t *ctr = mgf + mgf_sz - 4;

    //  MGF1 counter mode
    for (size_t i = 0; i < ctx->prm->m; i += 32) {
        uint32_t c = i / 32;
        ctr[0] = c >> 24;
        ctr[1] = (c >> 16) & 0xFF;
        ctr[2] = (c >> 8) & 0xFF;
        ctr[3] = c & 0xFF;

        sm3_init(&sm3_ctx);
        sm3_update(&sm3_ctx, mgf, mgf_sz);
        if ((ctx->prm->m - i) >= 32) {
            sm3_final(&sm3_ctx, h + i);
        } else {
            sm3_final(&sm3_ctx, mgf);
            memcpy(h + i, mgf, ctx->prm->m - i);
        }
    }

}

//  Append the 22-byte compressed address after the cached seed block.

static void sm3_adrsc(sm3_t *sm3_ctx, const slh_ctx_t *ctx)
{
    uint8_t buf[22];
    adrsc_22(ctx, buf);
    sm3_update(sm3_ctx, buf, 22);
}


//  PRF(PK.seed, SK.seed, ADRS) =
//      Trunc_n(SM3(PK.seed || toByte(0, 64 - n) || ADRSc || SK.seed))

static void sm3_prf( slh_ctx_t *ctx,
                        uint8_t *h)
{
    sm3_t sm3_ctx;
    size_t  n = ctx->prm->n;

    sm3_copy(&sm3_ctx, &ctx->sm3_pk_seed);
    sm3_adrsc(&sm3_ctx, ctx);
    sm3_update(&sm3_ctx, ctx->sk_seed, n);
    sm3_final_pad(&sm3_ctx);
    sm3_compress(sm3_ctx.s);
    memcpy(h, sm3_ctx.s, n);
}

//  PRFmsg(SK.prf, opt_rand, M) =
//      Trunc_n(HMAC-SM3(SK.prf, opt_rand || M))

static void sm3_prf_msg( slh_ctx_t *ctx,
                            uint8_t *h,
                            const uint8_t *opt_rand,
                            const uint8_t *m, size_t m_sz)
{
    unsigned i;
    sm3_t sm3_ctx;
    uint8_t pad[64], buf[32];
    size_t  n = ctx->prm->n;

    //  ipad
    memcpy(pad, ctx->sk_prf, n);
    for (i = 0; i < n; i++) {
        pad[i] ^= 0x36;
    }
    memset(pad + n, 0x36, 64 - n);

    sm3_init(&sm3_ctx);
    sm3_update(&sm3_ctx, pad, 64);
    sm3_update(&sm3_ctx, opt_rand, n);
    sm3_update(&sm3_ctx, m, m_sz);
    sm3_final(&sm3_ctx, buf);

    //  opad
    for (i = 0; i < 64; i++) {
        pad[i] ^= 0x36 ^ 0x5C;
    }

    sm3_init(&sm3_ctx);
    sm3_update(&sm3_ctx, pad, 64);
    sm3_update(&sm3_ctx, buf, 32);
    sm3_final_len(&sm3_ctx, h, n);
}

//  T_l(PK.seed, ADRS, Ml) =
//      Trunc_n(SM3(PK.seed || toByte(0, 64 - n) || ADRSc || Ml ))

static void sm3_tl( slh_ctx_t *ctx,
                        uint8_t *h,
                        const uint8_t *m, size_t m_sz)
{
    sm3_t sm3_ctx;
    size_t  n = ctx->prm->n;

    sm3_copy(&sm3_ctx, &ctx->sm3_pk_seed);
    sm3_adrsc(&sm3_ctx, ctx);
    sm3_update(&sm3_ctx, m, m_sz);
    sm3_final_len(&sm3_ctx, h, n);
}

//  F(PK.seed, ADRS, M1 ) =
//      Trunc_n(SM3(PK.seed || toByte(0, 64 - n) || ADRSc || M1 ))

static void sm3_f( slh_ctx_t *ctx,
                        uint8_t *h, const uint8_t *m1)
{
    sm3_tl(ctx, h, m1, ctx->prm->n);
}

//  H(PK.seed, ADRS, M2 ) =
//      Trunc_n(SM3(PK.seed || toByte(0, 64 - n) || ADRSc || M2 ))

static void sm3_h( slh_ctx_t *ctx,
                        uint8_t *h,
                        const uint8_t *m1, const uint8_t *m2)
{
    sm3_t sm3_ctx;
    size_t  n = ctx->prm->n;

    sm3_copy(&sm3_ctx, &ctx->sm3_pk_seed);
    sm3_adrsc(&sm3_ctx, ctx);
    sm3_update(&sm3_ctx, m1, n);
    sm3_update(&sm3_ctx, m2, n);
    sm3_final_len(&sm3_ctx, h, n);
}

//  create a context

static void sm3_mk_ctx(slh_ctx_t *ctx,
                        const uint8_t *pk, const uint8_t *sk,
                        const slh_param_t *prm)
{
    ctx->prm = prm;
    size_t n = prm->n;

    ctx->prm = prm;     //  store fixed parameters
    if (sk != NULL) {
        memcpy( ctx->sk_seed,   sk,         n );
        memcpy( ctx->sk_prf,    sk + n,     n );
        memcpy( ctx->pk_seed,   sk + 2*n,   n );
        memcpy( ctx->pk_root,   sk + 3*n,   n );
    } else  if (pk != NULL) {
        memcpy( ctx->pk_seed,   pk,         n );
        memcpy( ctx->pk_root,   pk + n,     n );
    }

    //  Cache SM3 after PK.seed || zeroes(64 - n), before final padding.
    uint8_t buf[128-24];
    memset(buf, 0x00, sizeof(buf));
    sm3_init(&ctx->sm3_pk_seed);
    sm3_update(&ctx->sm3_pk_seed, ctx->pk_seed, n);
    sm3_update(&ctx->sm3_pk_seed, buf, 64 - n);

    // Reuse this state for PRF, F, H and T_l, not H_msg or PRF_msg.

    //  local ADRS buffer
    ctx->adrs = &ctx->t_adrs;
}

//  === Chaining function used in WOTS+
//  Algorithm 5: chain(X, i, s, PK.seed, ADRS)

static void sm3_chain(   slh_ctx_t *ctx, uint8_t *tmp, const uint8_t *x,
                            uint32_t i, uint32_t s)
{
    uint32_t j;
    size_t n = ctx->prm->n;
    sm3_t sm3;
    uint32_t sp[8 + 24];
    uint8_t *mp = (uint8_t *) &sp[8];
    uint8_t *op = (uint8_t *) &sm3.s[8];

    //  these cases exist
    if (s == 0) {
        memcpy(tmp, x, n);
        return;
    }

    //  set initial address
    adrs_set_hash_address(ctx, i);

    //  initial set-up
    sm3_copy(&sm3, &ctx->sm3_pk_seed);
    sm3_adrsc(&sm3, ctx);
    sm3_update(&sm3, x, n);
    if (s == 1) {
        //  just one hash
        sm3_final_len(&sm3, tmp, n);
        return;
    }
    sm3_final_pad(&sm3);
    memcpy(sp, sm3.s, sizeof(sp));
    sm3_compress(sp);

    //  iteration
    for (j = 1; j < s; j++) {
        memcpy(mp + 22, sp, n);         //  copy result back to input
        slh_tobyte(mp + 18, i + j, 4);  //  hash address, last part of ADSc
        memcpy(sp, sm3.s, 32 + 18);    //  PK.seed compressed, start of ADRSc
        memcpy(mp + 22 + n, op + 22 + n, 64 - 22 - n);  //  padding
        sm3_compress(sp);
    }

    //  final output
    memcpy(tmp, sp, n);
}

//  Combination WOTS PRF + Chain

static void sm3_wots_chain( slh_ctx_t *ctx, uint8_t *tmp, uint32_t s)
{
    //  PRF secret key
    adrs_set_type(ctx, ADRS_WOTS_PRF);
    adrs_set_tree_index(ctx, 0);
    sm3_prf(ctx, tmp);

    //  chain
    adrs_set_type(ctx, ADRS_WOTS_HASH);
    adrs_set_tree_index(ctx, 0);
    sm3_chain( ctx, tmp, tmp, 0, s);
}

//  Combination FORS PRF + F (if s == 1)

static void sm3_fors_hash( slh_ctx_t *ctx, uint8_t *tmp, uint32_t s)
{
    //  PRF secret key
    adrs_set_type(ctx, ADRS_FORS_PRF);
    adrs_set_tree_height(ctx, 0);
    sm3_prf(ctx, tmp);

    //  hash it again
    if (s == 1) {
        adrs_set_type(ctx, ADRS_FORS_TREE);
        sm3_f(ctx, tmp, tmp);
    }
}

//  128s/f: parameter labels describe geometry, not a security claim.

const slh_param_t slh_dsa_sm3_128s = { .alg_id ="SLH-DSA-SM3-128s",
    .n= 16, .h= 63, .d= 7, .hp= 9, .a= 12, .k= 14, .lg_w= 4, .m= 30,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};

const slh_param_t slh_dsa_sm3_128f = { .alg_id ="SLH-DSA-SM3-128f",
    .n= 16, .h= 66, .d= 22, .hp= 3, .a= 6, .k= 33, .lg_w= 4, .m= 34,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};

//  192s/f and 256s/f use SM3 throughout, including H_msg and T_l.

const slh_param_t slh_dsa_sm3_192s = { .alg_id ="SLH-DSA-SM3-192s",
    .n= 24, .h= 63, .d= 7, .hp= 9, .a= 14, .k= 17, .lg_w= 4, .m= 39,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};

const slh_param_t slh_dsa_sm3_192f = { .alg_id ="SLH-DSA-SM3-192f",
    .n= 24, .h= 66, .d= 22, .hp= 3, .a= 8, .k= 33, .lg_w= 4, .m= 42,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};

const slh_param_t slh_dsa_sm3_256s = { .alg_id ="SLH-DSA-SM3-256s",
    .n= 32, .h= 64, .d= 8, .hp= 8, .a= 14, .k= 22, .lg_w= 4, .m= 47,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};

const slh_param_t slh_dsa_sm3_256f = { .alg_id ="SLH-DSA-SM3-256f",
    .n= 32, .h= 68, .d= 17, .hp= 4, .a= 9, .k= 35, .lg_w= 4, .m= 49,
    .mk_ctx= sm3_mk_ctx, .chain= sm3_chain,
    .wots_chain= sm3_wots_chain, .fors_hash= sm3_fors_hash,
    .h_msg= sm3_h_msg, .prf= sm3_prf, .prf_msg= sm3_prf_msg,
    .h_f= sm3_f, .h_h= sm3_h, .h_t= sm3_tl
};
