#include "quentra_abi.h"

static uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64u - n));
}

static uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64u - n));
}

static uint64_t gf2_add(uint64_t a, uint64_t b) {
    return (a | b) - (a & b);
}

static void weave_pair(uint64_t *a, uint64_t *b, uint64_t m) {
    uint64_t w = (*b << 1) | 1ULL;
    uint64_t va = (*a + m) * w;
    uint64_t vb = gf2_add(*b, rotl64(va, 23u));
    uint64_t blend = (vb & m) + ((~vb) & va);
    va = gf2_add(va, rotr64(blend, 13u));
    vb = vb + rotr64(va, 37u);
    *a = va;
    *b = vb;
}

void quentra_lane_weave_round(
    uint64_t state[QUENTRA_BLOCK_WORDS],
    uint64_t salt_lane,
    uint64_t epoch_lane
) {
    const uint64_t k0 = 0x6A09E667F3BCC909ULL;
    const uint64_t k1 = 0x9E3779B97F4A7C15ULL;
    uint64_t m0;
    uint64_t m1;
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t s3;
    uint64_t s4;
    uint64_t s5;
    uint64_t s6;
    uint64_t s7;

    if (state == NULL) {
        return;
    }

    m0 = (salt_lane * k0) + epoch_lane;
    m1 = (epoch_lane * k1) + rotr64(salt_lane, 17u);

    s0 = state[0];
    s1 = state[1];
    s2 = state[2];
    s3 = state[3];
    s4 = state[4];
    s5 = state[5];
    s6 = state[6];
    s7 = state[7];

    weave_pair(&s0, &s1, m0);
    weave_pair(&s2, &s3, m1);
    weave_pair(&s4, &s5, gf2_add(m0, m1));
    weave_pair(&s6, &s7, m0 + m1);

    s0 = gf2_add(s0, rotr64(s3, 11u));
    s2 = s2 + rotl64(s5, 19u);
    s4 = gf2_add(s4, rotr64(s7, 29u));
    s6 = s6 + rotl64(s1, 31u);
    s1 = gf2_add(s1, rotr64(s4, 7u));
    s3 = s3 + rotl64(s6, 17u);
    s5 = gf2_add(s5, rotr64(s0, 41u));
    s7 = s7 + rotl64(s2, 53u);

    state[0] = s0;
    state[1] = s1;
    state[2] = s2;
    state[3] = s3;
    state[4] = s4;
    state[5] = s5;
    state[6] = s6;
    state[7] = s7;
}

void quentra_lane_unweave_fold(
    uint64_t       state[QUENTRA_BLOCK_WORDS],
    const uint64_t peer[QUENTRA_BLOCK_WORDS]
) {
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t s3;
    uint64_t s4;
    uint64_t s5;
    uint64_t s6;
    uint64_t s7;

    if (state == NULL || peer == NULL) {
        return;
    }

    s0 = (state[0] + peer[3]) * ((peer[5] << 1) | 1ULL);
    s0 = gf2_add(s0, rotr64(peer[0], 17u));

    s1 = (state[1] + peer[4]) * ((peer[6] << 1) | 1ULL);
    s1 = gf2_add(s1, rotl64(peer[1], 23u));

    s2 = (state[2] + peer[5]) * ((peer[7] << 1) | 1ULL);
    s2 = gf2_add(s2, rotr64(peer[2], 29u));

    s3 = (state[3] + peer[6]) * ((peer[0] << 1) | 1ULL);
    s3 = gf2_add(s3, rotl64(peer[3], 31u));

    s4 = (state[4] + peer[7]) * ((peer[1] << 1) | 1ULL);
    s4 = gf2_add(s4, rotr64(peer[4], 37u));

    s5 = (state[5] + peer[0]) * ((peer[2] << 1) | 1ULL);
    s5 = gf2_add(s5, rotl64(peer[5], 41u));

    s6 = (state[6] + peer[1]) * ((peer[3] << 1) | 1ULL);
    s6 = gf2_add(s6, rotr64(peer[6], 43u));

    s7 = (state[7] + peer[2]) * ((peer[4] << 1) | 1ULL);
    s7 = gf2_add(s7, rotl64(peer[7], 47u));

    state[0] = s0;
    state[1] = s1;
    state[2] = s2;
    state[3] = s3;
    state[4] = s4;
    state[5] = s5;
    state[6] = s6;
    state[7] = s7;
}
