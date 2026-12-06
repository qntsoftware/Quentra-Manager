#include "quentra_domain_binder.hpp"

#include <cstring>

namespace quentra {

namespace {

constexpr uint64_t BIND_ENC_DOMAIN    = 0x515452424E444531ULL;
constexpr uint64_t BIND_MAC_DOMAIN    = 0x515452424E444D32ULL;
constexpr uint64_t BIND_AAD_DOMAIN    = 0x515452424E444133ULL;
constexpr uint64_t BIND_EPOCH_ENC_DOM = 0x51545245504F4534ULL;
constexpr uint64_t BIND_EPOCH_MAC_DOM = 0x51545245504F4D35ULL;
constexpr uint64_t SILVER_ODD_CONST   = 0x6A09E667F3BCC909ULL;
constexpr uint64_t GOLDEN_ODD_CONST   = 0x9E3779B97F4A7C15ULL;

struct BinderZeroGuard {
    void *ptr;
    size_t len;

    ~BinderZeroGuard() noexcept {
        quentra_secure_zero(ptr, len);
    }
};

uint64_t gf2_add_u64(uint64_t a, uint64_t b) noexcept {
    return (a | b) - (a & b);
}

uint64_t load_le64(const uint8_t *src) noexcept {
    return static_cast<uint64_t>(src[0]) |
           (static_cast<uint64_t>(src[1]) << 8) |
           (static_cast<uint64_t>(src[2]) << 16) |
           (static_cast<uint64_t>(src[3]) << 24) |
           (static_cast<uint64_t>(src[4]) << 32) |
           (static_cast<uint64_t>(src[5]) << 40) |
           (static_cast<uint64_t>(src[6]) << 48) |
           (static_cast<uint64_t>(src[7]) << 56);
}

uint64_t fold_aad_digest(const uint8_t *aad, size_t aad_len) noexcept {
    uint64_t acc = BIND_AAD_DOMAIN + (static_cast<uint64_t>(aad_len) * SILVER_ODD_CONST);
    if (aad == nullptr || aad_len == 0u) {
        return acc;
    }
    for (size_t i = 0u; i < aad_len; ++i) {
        const uint64_t lane = (static_cast<uint64_t>(aad[i]) + 1ULL) * GOLDEN_ODD_CONST;
        acc = gf2_add_u64((acc << 7) | (acc >> 57), lane);
        acc = (acc + static_cast<uint64_t>(i)) * SILVER_ODD_CONST;
    }
    return acc;
}

}

void DomainBinder::bind_keys(
    const uint8_t master_key[QUENTRA_MASTER_KEY_LEN],
    quentra_profile_t profile,
    const uint8_t *salt,
    const uint8_t *nonce,
    uint16_t flags,
    uint64_t epoch,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t rounds,
    uint64_t out_enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t out_mac_key[QUENTRA_BLOCK_WORDS]
) noexcept {
    if (master_key == nullptr || salt == nullptr || nonce == nullptr ||
        out_enc_key == nullptr || out_mac_key == nullptr) {
        return;
    }

    uint64_t seed[QUENTRA_BLOCK_WORDS];
    uint64_t state[QUENTRA_BLOCK_WORDS];
    BinderZeroGuard seed_guard{seed, sizeof(seed)};
    BinderZeroGuard state_guard{state, sizeof(state)};

    for (size_t i = 0u; i < 4u; ++i) {
        seed[i] = load_le64(master_key + i * 8u);
        seed[i + 4u] = load_le64(salt + i * 8u);
    }

    const uint64_t aad_digest = fold_aad_digest(aad, aad_len);

    state[0] = load_le64(nonce);
    state[1] = load_le64(nonce + 8u);
    state[2] = load_le64(nonce + 16u);
    state[3] = static_cast<uint64_t>(QUENTRA_PROTOCOL_VERSION) |
               (static_cast<uint64_t>(profile) << 8) |
               (static_cast<uint64_t>(flags) << 16);
    state[4] = gf2_add_u64(seed[0], seed[4]) + epoch;
    state[5] = seed[1] + seed[5] + aad_digest;
    state[6] = gf2_add_u64(seed[2], seed[6]);
    state[7] = BIND_ENC_DOMAIN;

    const uint32_t kdf_rounds = rounds + 4u;
    quentra_lane_weave_round(state, seed[4], epoch);
    quentra_asm_diffuse_mix(state, seed);
    quentra_asm_permute_block(state, seed, kdf_rounds);
    quentra_lane_unweave_fold(state, seed);
    std::memcpy(out_enc_key, state, QUENTRA_BLOCK_BYTES);

    state[7] = gf2_add_u64(state[7], BIND_MAC_DOMAIN);
    quentra_lane_weave_round(state, seed[5], gf2_add_u64(epoch, aad_digest));
    quentra_asm_diffuse_mix(state, seed);
    quentra_asm_permute_block(state, seed, kdf_rounds);
    quentra_lane_unweave_fold(state, out_enc_key);
    std::memcpy(out_mac_key, state, QUENTRA_BLOCK_BYTES);
}

void DomainBinder::bind_epoch(
    quentra_profile_t profile,
    const uint8_t salt[QUENTRA_SALT_LEN],
    const uint8_t base_nonce[QUENTRA_NONCE_LEN],
    uint64_t epoch,
    uint64_t chunk_index,
    uint32_t rounds,
    uint64_t enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t mac_key[QUENTRA_BLOCK_WORDS]
) noexcept {
    if (salt == nullptr || base_nonce == nullptr || enc_key == nullptr || mac_key == nullptr) {
        return;
    }

    uint64_t next_enc[QUENTRA_BLOCK_WORDS];
    uint64_t next_mac[QUENTRA_BLOCK_WORDS];
    uint64_t ctx_words[QUENTRA_BLOCK_WORDS];
    BinderZeroGuard enc_guard{next_enc, sizeof(next_enc)};
    BinderZeroGuard mac_guard{next_mac, sizeof(next_mac)};
    BinderZeroGuard ctx_guard{ctx_words, sizeof(ctx_words)};

    const uint64_t lucas_ep = (epoch + 1ULL) * SILVER_ODD_CONST + GOLDEN_ODD_CONST;
    const uint32_t ratchet_rounds = rounds + 4u;

    ctx_words[0] = epoch;
    ctx_words[1] = chunk_index;
    ctx_words[2] = load_le64(salt);
    ctx_words[3] = load_le64(base_nonce) + static_cast<uint64_t>(profile);
    ctx_words[4] = gf2_add_u64(mac_key[0], enc_key[4]);
    ctx_words[5] = mac_key[1] + enc_key[5] + lucas_ep;
    ctx_words[6] = gf2_add_u64(mac_key[2], enc_key[6]);
    ctx_words[7] = BIND_EPOCH_ENC_DOM;

    std::memcpy(next_enc, enc_key, QUENTRA_BLOCK_BYTES);
    quentra_lane_weave_round(next_enc, load_le64(salt + 8u), lucas_ep);
    quentra_asm_diffuse_mix(next_enc, ctx_words);
    quentra_asm_permute_block(next_enc, mac_key, ratchet_rounds);
    quentra_lane_unweave_fold(next_enc, ctx_words);

    ctx_words[7] = gf2_add_u64(BIND_EPOCH_MAC_DOM, lucas_ep);
    std::memcpy(next_mac, mac_key, QUENTRA_BLOCK_BYTES);
    quentra_lane_weave_round(next_mac, load_le64(salt + 16u), chunk_index + lucas_ep);
    quentra_asm_diffuse_mix(next_mac, ctx_words);
    quentra_asm_permute_block(next_mac, next_enc, ratchet_rounds);
    quentra_lane_unweave_fold(next_mac, next_enc);

    quentra_secure_zero(enc_key, QUENTRA_BLOCK_BYTES);
    quentra_secure_zero(mac_key, QUENTRA_BLOCK_BYTES);
    std::memcpy(enc_key, next_enc, QUENTRA_BLOCK_BYTES);
    std::memcpy(mac_key, next_mac, QUENTRA_BLOCK_BYTES);
}

}

extern "C" {

void quentra_domain_bind_keys(
    const uint8_t     master_key[QUENTRA_MASTER_KEY_LEN],
    quentra_profile_t profile,
    const uint8_t    *salt,
    const uint8_t    *nonce,
    uint16_t          flags,
    uint64_t          epoch,
    const uint8_t    *aad,
    size_t            aad_len,
    uint32_t          rounds,
    uint64_t          out_enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t          out_mac_key[QUENTRA_BLOCK_WORDS]
) {
    quentra::DomainBinder::bind_keys(
        master_key,
        profile,
        salt,
        nonce,
        flags,
        epoch,
        aad,
        aad_len,
        rounds,
        out_enc_key,
        out_mac_key
    );
}

void quentra_domain_bind_epoch(
    quentra_profile_t profile,
    const uint8_t     salt[QUENTRA_SALT_LEN],
    const uint8_t     base_nonce[QUENTRA_NONCE_LEN],
    uint64_t          epoch,
    uint64_t          chunk_index,
    uint32_t          rounds,
    uint64_t          enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t          mac_key[QUENTRA_BLOCK_WORDS]
) {
    quentra::DomainBinder::bind_epoch(
        profile,
        salt,
        base_nonce,
        epoch,
        chunk_index,
        rounds,
        enc_key,
        mac_key
    );
}

}
