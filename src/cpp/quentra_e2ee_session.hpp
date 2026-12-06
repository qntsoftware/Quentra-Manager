#ifndef QUENTRA_E2EE_SESSION_HPP
#define QUENTRA_E2EE_SESSION_HPP

#include "quentra_abi.h"

#include <array>
#include <cstddef>
#include <cstdint>

namespace quentra {

class E2EESession {
public:
    E2EESession(
        quentra_profile_t profile,
        const uint8_t *shared_secret,
        size_t shared_secret_len,
        const uint8_t session_salt[QUENTRA_SALT_LEN],
        uint64_t session_id,
        uint64_t local_id,
        uint64_t peer_id,
        uint64_t epoch_interval,
        uint64_t max_clock_skew_ms
    ) noexcept;
    ~E2EESession() noexcept;

    E2EESession(const E2EESession &) = delete;
    E2EESession &operator=(const E2EESession &) = delete;
    E2EESession(E2EESession &&) = delete;
    E2EESession &operator=(E2EESession &&) = delete;

    bool ready() const noexcept;
    uint64_t send_epoch() const noexcept;
    uint64_t recv_epoch() const noexcept;

    quentra_status_t seal(
        const uint8_t *aad,
        size_t aad_len,
        uint64_t now_ms,
        const uint8_t *plaintext,
        size_t plaintext_len,
        uint8_t *out_wire,
        size_t out_wire_cap,
        size_t *out_wire_len
    );

    quentra_status_t open(
        const uint8_t *wire,
        size_t wire_len,
        const uint8_t *aad,
        size_t aad_len,
        uint64_t now_ms,
        quentra_defense_t *def,
        uint8_t *out_plaintext,
        size_t out_plaintext_cap,
        size_t *out_plaintext_len
    );

    void destroy() noexcept;

private:
    quentra_status_t ratchet_direction(bool is_send) noexcept;

    quentra_profile_t profile_;
    bool ready_;
    std::array<uint8_t, QUENTRA_SALT_LEN> salt_;
    std::array<uint8_t, QUENTRA_MASTER_KEY_LEN> send_master_;
    std::array<uint8_t, QUENTRA_MASTER_KEY_LEN> recv_master_;
    uint64_t session_id_;
    uint64_t local_id_;
    uint64_t peer_id_;
    uint64_t send_seq_;
    uint64_t recv_seq_;
    uint64_t send_epoch_;
    uint64_t recv_epoch_;
    uint64_t epoch_interval_;
    uint64_t max_clock_skew_ms_;
};

}

#endif
