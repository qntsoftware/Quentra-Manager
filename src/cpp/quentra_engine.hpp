#ifndef QUENTRA_ENGINE_HPP
#define QUENTRA_ENGINE_HPP

#include "quentra_abi.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_set>

namespace quentra {

enum class EngineState : uint8_t {
    Uninitialized = 0,
    Ready = 1,
    Sealing = 2,
    Verifying = 3,
    Decrypting = 4,
    Destroyed = 5
};

enum class StreamState : uint8_t {
    Uninitialized = 0,
    Ready = 1,
    Active = 2,
    Finalized = 3,
    Destroyed = 4
};

struct NonceKey {
    std::array<uint8_t, QUENTRA_NONCE_LEN> bytes;

    bool operator==(const NonceKey &other) const noexcept {
        return bytes == other.bytes;
    }
};

struct NonceKeyHash {
    size_t operator()(const NonceKey &k) const noexcept {
        uint64_t h = 14695981039346656037ULL;
        for (uint8_t b : k.bytes) {
            h = (h + static_cast<uint64_t>(b)) * 1099511628211ULL;
        }
        return static_cast<size_t>(h);
    }
};

class Engine {
public:
    Engine(quentra_profile_t profile, const uint8_t *master_key) noexcept;
    ~Engine() noexcept;

    Engine(const Engine &) = delete;
    Engine &operator=(const Engine &) = delete;
    Engine(Engine &&) = delete;
    Engine &operator=(Engine &&) = delete;

    EngineState state() const noexcept;
    quentra_profile_t profile() const noexcept;
    uint32_t round_count() const noexcept;
    const uint8_t *master_key_data() const noexcept;

    quentra_status_t register_nonce(const uint8_t *nonce);

    quentra_status_t seal(
        const uint8_t *salt,
        const uint8_t *nonce,
        const uint8_t *aad,
        size_t aad_len,
        const uint8_t *plaintext,
        size_t plaintext_len,
        uint8_t *out_packet,
        size_t out_packet_cap,
        size_t *out_packet_len
    );

    quentra_status_t open(
        const uint8_t *packet,
        size_t packet_len,
        const uint8_t *aad,
        size_t aad_len,
        uint8_t *out_plaintext,
        size_t out_plaintext_cap,
        size_t *out_plaintext_len
    ) noexcept;

    void destroy() noexcept;

private:
    quentra_profile_t profile_;
    EngineState state_;
    std::array<uint8_t, QUENTRA_MASTER_KEY_LEN> master_key_;
    std::unordered_set<NonceKey, NonceKeyHash> used_nonces_;
};

class StreamEngine {
public:
    StreamEngine(
        quentra_profile_t profile,
        const uint8_t *master_key,
        const uint8_t *salt,
        const uint8_t *base_nonce,
        uint64_t epoch_interval,
        bool is_encrypt
    ) noexcept;
    ~StreamEngine() noexcept;

    StreamEngine(const StreamEngine &) = delete;
    StreamEngine &operator=(const StreamEngine &) = delete;
    StreamEngine(StreamEngine &&) = delete;
    StreamEngine &operator=(StreamEngine &&) = delete;

    StreamState state() const noexcept;
    uint64_t epoch() const noexcept;

    quentra_status_t push_chunk(
        const uint8_t *aad,
        size_t aad_len,
        const uint8_t *plaintext,
        size_t plaintext_len,
        bool is_final,
        uint8_t *out_packet,
        size_t out_packet_cap,
        size_t *out_packet_len
    );

    quentra_status_t pull_chunk(
        const uint8_t *packet,
        size_t packet_len,
        const uint8_t *aad,
        size_t aad_len,
        uint8_t *out_plaintext,
        size_t out_plaintext_cap,
        size_t *out_plaintext_len,
        int *out_is_final
    ) noexcept;

    quentra_status_t finish() const noexcept;
    void destroy() noexcept;

private:
    void derive_chunk_nonce(uint8_t out_nonce[QUENTRA_NONCE_LEN]) const noexcept;
    void ratchet_epoch() noexcept;

    quentra_profile_t profile_;
    StreamState state_;
    bool is_encrypt_;
    std::array<uint8_t, QUENTRA_SALT_LEN> salt_;
    std::array<uint8_t, QUENTRA_NONCE_LEN> base_nonce_;
    uint64_t enc_key_[QUENTRA_BLOCK_WORDS];
    uint64_t mac_key_[QUENTRA_BLOCK_WORDS];
    uint64_t epoch_;
    uint64_t epoch_interval_;
    uint64_t chunk_index_;
};

}

#endif
