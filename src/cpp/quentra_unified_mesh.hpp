#ifndef QUENTRA_UNIFIED_MESH_HPP
#define QUENTRA_UNIFIED_MESH_HPP

#include "quentra_abi.h"

#include <array>
#include <cstddef>
#include <cstdint>

namespace quentra {

class UnifiedMesh {
public:
    UnifiedMesh(
        quentra_profile_t profile,
        const uint8_t *shared_secret,
        size_t shared_secret_len,
        const uint8_t session_salt[QUENTRA_SALT_LEN],
        uint64_t session_id,
        uint64_t local_id,
        uint64_t peer_id,
        uint64_t local_platform_tag,
        quentra_os_class_t local_os_class,
        uint32_t stream_window_bytes,
        uint64_t epoch_interval,
        uint64_t max_clock_skew_ms,
        uint32_t defense_lock_threshold
    ) noexcept;
    ~UnifiedMesh() noexcept;

    UnifiedMesh(const UnifiedMesh &) = delete;
    UnifiedMesh &operator=(const UnifiedMesh &) = delete;
    UnifiedMesh(UnifiedMesh &&) = delete;
    UnifiedMesh &operator=(UnifiedMesh &&) = delete;

    bool ready() const noexcept;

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
        uint8_t *out_plaintext,
        size_t out_plaintext_cap,
        size_t *out_plaintext_len
    );

    quentra_status_t stream_push(
        const uint8_t *aad,
        size_t aad_len,
        const uint8_t *plaintext,
        size_t plaintext_len,
        bool is_final,
        uint8_t *out_packet,
        size_t out_packet_cap,
        size_t *out_packet_len
    );

    quentra_status_t stream_pull(
        const uint8_t *packet,
        size_t packet_len,
        const uint8_t *aad,
        size_t aad_len,
        uint64_t now_ms,
        uint8_t *out_plaintext,
        size_t out_plaintext_cap,
        size_t *out_plaintext_len,
        int *out_is_final
    );

    quentra_status_t status(
        quentra_defense_level_t *out_level,
        uint32_t *out_score,
        uint64_t *out_send_epoch,
        uint64_t *out_recv_epoch,
        uint32_t *out_local_planets,
        uint32_t *out_local_repr_len,
        uint32_t *out_window_bytes
    ) const noexcept;

    void destroy() noexcept;

private:
    void init_directional_wide(
        const uint8_t *shared_secret,
        size_t shared_secret_len,
        uint64_t sender_id,
        uint64_t receiver_id,
        uint8_t out_wide_key[QUENTRA_WIDE_KEY_LEN],
        uint64_t out_wide_mesh[QUENTRA_WIDE_STATE_WORDS]
    ) noexcept;

    void advance_wide_mesh(
        uint64_t wide_mesh[QUENTRA_WIDE_STATE_WORDS],
        const uint8_t wide_key[QUENTRA_WIDE_KEY_LEN],
        uint64_t seq,
        uint64_t msg_ts
    ) noexcept;

    void build_coupled_aad(
        const uint64_t wide_mesh[QUENTRA_WIDE_STATE_WORDS],
        const uint8_t *user_aad,
        size_t user_aad_len,
        uint8_t *out_buf
    ) const noexcept;

    void run_local_orbital_guard(uint64_t step_seq, uint64_t now_ms) noexcept;
    void wipe_and_lock() noexcept;

    quentra_profile_t profile_;
    bool ready_;
    bool locked_;
    quentra_e2ee_t *e2ee_;
    quentra_defense_t *defense_;
    quentra_ctx_t *stream_send_ctx_;
    quentra_ctx_t *stream_recv_ctx_;
    quentra_stream_t *stream_enc_;
    quentra_stream_t *stream_dec_;
    std::array<uint8_t, QUENTRA_SALT_LEN> salt_;
    std::array<uint8_t, QUENTRA_MASTER_KEY_LEN> orb_guard_seed_;
    std::array<uint8_t, QUENTRA_WIDE_KEY_LEN> wide_send_key_;
    std::array<uint8_t, QUENTRA_WIDE_KEY_LEN> wide_recv_key_;
    uint64_t wide_send_mesh_[QUENTRA_WIDE_STATE_WORDS];
    uint64_t wide_recv_mesh_[QUENTRA_WIDE_STATE_WORDS];
    uint64_t session_id_;
    uint64_t local_id_;
    uint64_t peer_id_;
    uint64_t local_platform_tag_;
    quentra_os_class_t local_os_class_;
    uint32_t stream_window_bytes_;
    uint64_t epoch_interval_;
    uint64_t send_seq_;
    uint64_t recv_seq_;
    uint64_t stream_send_seq_;
    uint64_t stream_recv_seq_;
    uint32_t local_planets_;
    uint32_t local_repr_len_;
};

}

#endif
