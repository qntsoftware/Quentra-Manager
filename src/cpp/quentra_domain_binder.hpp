#ifndef QUENTRA_DOMAIN_BINDER_HPP
#define QUENTRA_DOMAIN_BINDER_HPP

#include "quentra_abi.h"

#include <cstddef>
#include <cstdint>

namespace quentra {

class DomainBinder {
public:
    static void bind_keys(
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
    ) noexcept;

    static void bind_epoch(
        quentra_profile_t profile,
        const uint8_t salt[QUENTRA_SALT_LEN],
        const uint8_t base_nonce[QUENTRA_NONCE_LEN],
        uint64_t epoch,
        uint64_t chunk_index,
        uint32_t rounds,
        uint64_t enc_key[QUENTRA_BLOCK_WORDS],
        uint64_t mac_key[QUENTRA_BLOCK_WORDS]
    ) noexcept;
};

}

#endif
