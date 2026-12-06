#include "quentra_abi.h"

#include <string.h>

static uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64u - n));
}

static uint64_t gf2_add_u64(uint64_t a, uint64_t b) {
    return (a | b) - (a & b);
}

static uint8_t gf2_add_u8(uint8_t a, uint8_t b) {
    return (uint8_t)((a | b) - (a & b));
}

static uint64_t gf2_xtime(uint64_t a) {
    uint64_t mask = 0ULL - (a >> 63);
    return gf2_add_u64(a << 1, mask & 0x1BULL);
}

static uint64_t gf2_poly_mix(uint64_t a) {
    uint64_t t1 = gf2_xtime(a);
    uint64_t t2 = gf2_xtime(t1);
    uint64_t t3 = gf2_xtime(t2);
    uint64_t t4 = gf2_xtime(t3);
    return gf2_add_u64(gf2_add_u64(a, t1), t4);
}

static uint64_t load_le64(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static void store_le64(uint8_t *dst, uint64_t val) {
    dst[0] = (uint8_t)(val & 0xFFu);
    dst[1] = (uint8_t)((val >> 8) & 0xFFu);
    dst[2] = (uint8_t)((val >> 16) & 0xFFu);
    dst[3] = (uint8_t)((val >> 24) & 0xFFu);
    dst[4] = (uint8_t)((val >> 32) & 0xFFu);
    dst[5] = (uint8_t)((val >> 40) & 0xFFu);
    dst[6] = (uint8_t)((val >> 48) & 0xFFu);
    dst[7] = (uint8_t)((val >> 56) & 0xFFu);
}

static void compute_orbital_ram_mask(
    const quentra_orbital_key_t *orb_key,
    uint8_t out_mask[QUENTRA_MASTER_KEY_LEN]
) {
    uint64_t state[QUENTRA_BLOCK_WORDS];
    uint64_t rk[QUENTRA_BLOCK_WORDS];
    size_t i;

    for (i = 0u; i < QUENTRA_BLOCK_WORDS; ++i) {
        state[i] = orb_key->orbits[i];
        rk[i] = orb_key->phase_coeffs[i];
    }
    quentra_lane_weave_round(state, (uint64_t)orb_key->planet_count, (uint64_t)orb_key->repr_len);
    quentra_asm_permute_block(state, rk, 12u);

    for (i = 0u; i < 4u; ++i) {
        store_le64(out_mask + i * 8u, state[i]);
    }
    quentra_secure_zero(state, sizeof(state));
    quentra_secure_zero(rk, sizeof(rk));
}

quentra_status_t quentra_orbital_derive_transient(
    const uint8_t                base_key[QUENTRA_MASTER_KEY_LEN],
    const uint8_t                salt[QUENTRA_SALT_LEN],
    const uint8_t                nonce[QUENTRA_NONCE_LEN],
    const quentra_orbital_ctx_t *orb_ctx,
    uint64_t                     now_ms,
    quentra_orbital_key_t       *out_orb_key
) {
    uint64_t state[QUENTRA_BLOCK_WORDS];
    uint64_t rk[QUENTRA_BLOCK_WORDS];
    uint8_t ram_mask[QUENTRA_MASTER_KEY_LEN];
    uint64_t ttl;
    uint32_t pcount;
    uint32_t rlen;
    size_t i;

    if (base_key == NULL || salt == NULL || nonce == NULL || orb_ctx == NULL || out_orb_key == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_secure_zero(out_orb_key, sizeof(*out_orb_key));

    for (i = 0u; i < 4u; ++i) {
        rk[i] = load_le64(salt + i * 8u);
        rk[i + 4u] = load_le64(base_key + i * 8u);
    }

    state[0] = orb_ctx->platform_tag * 0x6A09E667F3BCC909ULL;
    state[1] = ((uint64_t)orb_ctx->os_class << 32) | (uint64_t)orb_ctx->target;
    state[2] = orb_ctx->domain_id;
    state[3] = orb_ctx->window_step;
    state[4] = load_le64(nonce);
    state[5] = load_le64(nonce + 8u);
    state[6] = load_le64(nonce + 16u);
    state[7] = 0x5154524F52424954ULL;

    quentra_lane_weave_round(state, orb_ctx->platform_tag, orb_ctx->domain_id);
    quentra_asm_diffuse_mix(state, rk);
    quentra_asm_permute_block(state, rk, 16u);

    pcount = 4u + (uint32_t)(state[0] % 5ULL);
    rlen = 48u + (uint32_t)(state[1] % 49ULL);
    out_orb_key->planet_count = pcount;
    out_orb_key->repr_len = rlen;

    for (i = 0u; i < QUENTRA_ORBITAL_MAX_PLANETS; ++i) {
        uint64_t orbit_base = gf2_poly_mix(state[i] + ((uint64_t)(i + 1u) * 0x9E3779B97F4A7C15ULL));
        uint64_t phase = rotr64(orbit_base, (unsigned int)(((i * 11u) + 7u) & 63u)) * ((orb_ctx->platform_tag << 1) | 1ULL);
        out_orb_key->orbits[i] = (i < (size_t)pcount) ? orbit_base : gf2_add_u64(orbit_base, 0x243F6A8885A308D3ULL);
        out_orb_key->phase_coeffs[i] = gf2_add_u64(phase, state[(i + 3u) & 7u]);
    }

    for (i = 0u; i < (size_t)rlen; ++i) {
        uint64_t w = out_orb_key->orbits[i & 7u] + out_orb_key->phase_coeffs[(i >> 3) & 7u];
        out_orb_key->device_repr[i] = (uint8_t)((w >> ((i & 7u) * 8u)) & 0xFFu);
    }

    compute_orbital_ram_mask(out_orb_key, ram_mask);
    for (i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) {
        out_orb_key->transient_key[i] = gf2_add_u8(base_key[i], ram_mask[i]);
    }

    ttl = (orb_ctx->ttl_ms == 0ULL) ? QUENTRA_ORBITAL_DEFAULT_TTL_MS : orb_ctx->ttl_ms;
    out_orb_key->created_ms = now_ms;
    out_orb_key->expires_ms = now_ms + ttl;
    out_orb_key->active = 1u;

    quentra_secure_zero(state, sizeof(state));
    quentra_secure_zero(rk, sizeof(rk));
    quentra_secure_zero(ram_mask, sizeof(ram_mask));

    return QUENTRA_OK;
}

quentra_status_t quentra_orbital_resolve(
    quentra_orbital_key_t *orb_key,
    uint64_t               now_ms,
    int                    consume_on_use,
    uint8_t                out_key[QUENTRA_MASTER_KEY_LEN]
) {
    uint8_t ram_mask[QUENTRA_MASTER_KEY_LEN];
    size_t i;

    if (orb_key == NULL || out_key == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    if (orb_key->active == 0u || now_ms < orb_key->created_ms || now_ms > orb_key->expires_ms) {
        quentra_secure_zero(orb_key, sizeof(*orb_key));
        quentra_secure_zero(out_key, QUENTRA_MASTER_KEY_LEN);
        return QUENTRA_ERR_ORBITAL_EXPIRED;
    }

    compute_orbital_ram_mask(orb_key, ram_mask);
    for (i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) {
        out_key[i] = gf2_add_u8(orb_key->transient_key[i], ram_mask[i]);
    }
    quentra_secure_zero(ram_mask, sizeof(ram_mask));

    if (consume_on_use != 0) {
        quentra_secure_zero(orb_key, sizeof(*orb_key));
    }

    return QUENTRA_OK;
}

void quentra_orbital_wipe(quentra_orbital_key_t *orb_key) {
    if (orb_key == NULL) {
        return;
    }
    quentra_secure_zero(orb_key, sizeof(*orb_key));
}

quentra_status_t quentra_orbital_open_with_ttl(
    quentra_profile_t            profile,
    const uint8_t                base_key[QUENTRA_MASTER_KEY_LEN],
    const quentra_orbital_ctx_t *orb_ctx,
    uint64_t                     key_created_ms,
    uint64_t                     now_ms,
    const uint8_t               *packet,
    size_t                       packet_len,
    const uint8_t               *aad,
    size_t                       aad_len,
    quentra_defense_t           *def,
    uint8_t                     *out_plaintext,
    size_t                       out_plaintext_cap,
    size_t                      *out_plaintext_len
) {
    quentra_packet_view_t view;
    quentra_orbital_key_t orb_key;
    uint8_t resolved_key[QUENTRA_MASTER_KEY_LEN];
    quentra_ctx_t *ctx = NULL;
    quentra_defense_level_t def_lvl = QUENTRA_DEFENSE_NORMAL;
    quentra_status_t st;

    if (base_key == NULL || orb_ctx == NULL || packet == NULL || out_plaintext_len == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    if (def != NULL) {
        st = quentra_defense_status(def, &def_lvl, NULL);
        if (st != QUENTRA_OK) {
            return st;
        }
        if (def_lvl == QUENTRA_DEFENSE_LOCKED) {
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    st = quentra_envelope_decode(packet, packet_len, &view);
    if (st != QUENTRA_OK) {
        if (def != NULL) {
            (void)quentra_defense_record_event(def, st, 0ULL, NULL, NULL);
        }
        return st;
    }

    st = quentra_orbital_derive_transient(
        base_key,
        view.header.salt,
        view.header.nonce,
        orb_ctx,
        key_created_ms,
        &orb_key
    );
    if (st != QUENTRA_OK) {
        quentra_orbital_wipe(&orb_key);
        return st;
    }

    st = quentra_orbital_resolve(&orb_key, now_ms, 1, resolved_key);
    quentra_orbital_wipe(&orb_key);
    if (st != QUENTRA_OK) {
        if (def != NULL) {
            (void)quentra_defense_record_event(def, st, 0ULL, NULL, NULL);
        }
        return st;
    }

    st = quentra_ctx_create(profile, resolved_key, QUENTRA_MASTER_KEY_LEN, &ctx);
    quentra_secure_zero(resolved_key, sizeof(resolved_key));
    if (st != QUENTRA_OK) {
        return st;
    }

    st = quentra_ctx_open(
        ctx,
        packet,
        packet_len,
        aad,
        aad_len,
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len
    );
    quentra_ctx_destroy(ctx);

    if (def != NULL) {
        (void)quentra_defense_record_event(def, st, (now_ms >= key_created_ms) ? (now_ms - key_created_ms) : 0ULL, NULL, NULL);
    }

    return st;
}
