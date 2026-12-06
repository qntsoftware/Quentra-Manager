#include "quentra_abi.h"

#include <string.h>

#define QUENTRA_TAG_DOMAIN_FIN 0x5154525441474637ULL

static uint64_t gf2_add_u64(uint64_t a, uint64_t b) {
    return (a | b) - (a & b);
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

void quentra_tag_chain_init(
    quentra_tag_chain_t *chain,
    const uint64_t       mac_key[QUENTRA_BLOCK_WORDS],
    uint64_t             domain_tag,
    uint32_t             rounds
) {
    if (chain == NULL || mac_key == NULL) {
        return;
    }

    memcpy(chain->state, mac_key, QUENTRA_BLOCK_BYTES);
    memcpy(chain->mac_key, mac_key, QUENTRA_BLOCK_BYTES);
    chain->absorbed_bytes = 0ULL;
    chain->rounds = rounds;
    chain->reserved = 0u;

    chain->state[7] = gf2_add_u64(chain->state[7], domain_tag);
    quentra_lane_weave_round(chain->state, domain_tag, (uint64_t)rounds);
    quentra_asm_permute_block(chain->state, chain->mac_key, chain->rounds);
}

void quentra_tag_chain_absorb(
    quentra_tag_chain_t *chain,
    uint64_t             section_domain,
    const uint8_t       *data,
    size_t               len
) {
    size_t offset = 0u;
    uint8_t tail[32];
    size_t rem;
    size_t i;

    if (chain == NULL) {
        return;
    }
    if (len > 0u && data == NULL) {
        return;
    }

    chain->state[7] = gf2_add_u64(chain->state[7], section_domain);
    quentra_lane_weave_round(chain->state, section_domain, (uint64_t)len);

    while (offset + 32u <= len) {
        for (i = 0u; i < 4u; ++i) {
            chain->state[i] = gf2_add_u64(chain->state[i], load_le64(data + offset + i * 8u));
        }
        quentra_asm_permute_block(chain->state, chain->mac_key, chain->rounds);
        offset += 32u;
    }

    memset(tail, 0, sizeof(tail));
    rem = len - offset;
    if (rem > 0u) {
        memcpy(tail, data + offset, rem);
    }
    tail[rem] = 0x80u;

    for (i = 0u; i < 4u; ++i) {
        chain->state[i] = gf2_add_u64(chain->state[i], load_le64(tail + i * 8u));
    }
    quentra_secure_zero(tail, sizeof(tail));
    quentra_asm_permute_block(chain->state, chain->mac_key, chain->rounds);
    chain->absorbed_bytes += (uint64_t)len;
}

void quentra_tag_chain_finalize(
    quentra_tag_chain_t *chain,
    uint64_t             meta0,
    uint64_t             meta1,
    uint64_t             meta2,
    uint8_t              out_tag[QUENTRA_TAG_LEN]
) {
    size_t i;

    if (chain == NULL || out_tag == NULL) {
        return;
    }

    chain->state[4] = gf2_add_u64(chain->state[4], meta0);
    chain->state[5] = chain->state[5] + meta1;
    chain->state[6] = gf2_add_u64(chain->state[6], meta2 + chain->absorbed_bytes);
    chain->state[7] = gf2_add_u64(chain->state[7], QUENTRA_TAG_DOMAIN_FIN);

    quentra_lane_unweave_fold(chain->state, chain->mac_key);
    quentra_asm_permute_block(chain->state, chain->mac_key, chain->rounds);
    quentra_asm_diffuse_mix(chain->state, chain->mac_key);
    quentra_asm_permute_block(chain->state, chain->mac_key, chain->rounds);

    for (i = 0u; i < 4u; ++i) {
        store_le64(out_tag + i * 8u, chain->state[i]);
    }

    quentra_secure_zero(chain, sizeof(*chain));
}

quentra_status_t quentra_tag_chain_verify(
    quentra_tag_chain_t *chain,
    uint64_t             meta0,
    uint64_t             meta1,
    uint64_t             meta2,
    const uint8_t        expected_tag[QUENTRA_TAG_LEN]
) {
    uint8_t computed[QUENTRA_TAG_LEN];
    int cmp;

    if (chain == NULL || expected_tag == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_tag_chain_finalize(chain, meta0, meta1, meta2, computed);
    cmp = quentra_ct_memcmp(computed, expected_tag, QUENTRA_TAG_LEN);
    quentra_secure_zero(computed, sizeof(computed));

    return (cmp == 0) ? QUENTRA_OK : QUENTRA_ERR_AUTH_FAILED;
}
