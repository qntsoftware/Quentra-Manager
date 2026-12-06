#include "quentra_unified_mesh.hpp"

#include <cstring>
#include <new>
#include <vector>

namespace quentra {

namespace {

constexpr size_t MESH_AAD_PREFIX_LEN = 64u;
constexpr uint64_t WIDE_MESH_TAG_LO  = 0x515452574D453130ULL;
constexpr uint64_t WIDE_MESH_TAG_HI  = 0x515452574D453234ULL;
constexpr uint64_t SILVER_ODD        = 0x6A09E667F3BCC909ULL;

struct MeshZeroGuard {
    void *ptr;
    size_t len;

    ~MeshZeroGuard() noexcept {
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

void store_le64(uint8_t *dst, uint64_t val) noexcept {
    dst[0] = static_cast<uint8_t>(val & 0xFFu);
    dst[1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
    dst[4] = static_cast<uint8_t>((val >> 32) & 0xFFu);
    dst[5] = static_cast<uint8_t>((val >> 40) & 0xFFu);
    dst[6] = static_cast<uint8_t>((val >> 48) & 0xFFu);
    dst[7] = static_cast<uint8_t>((val >> 56) & 0xFFu);
}

uint32_t normalize_window_bytes(uint32_t requested) noexcept {
    if (requested == 0u) {
        return QUENTRA_WIDE_CHUNK_64K;
    }
    if (requested < QUENTRA_WIDE_CHUNK_64K) {
        return QUENTRA_WIDE_CHUNK_64K;
    }
    if (requested > QUENTRA_WIDE_CHUNK_1M) {
        return QUENTRA_WIDE_CHUNK_1M;
    }
    return requested;
}

}

UnifiedMesh::UnifiedMesh(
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
) noexcept
    : profile_(profile),
      ready_(false),
      locked_(false),
      e2ee_(nullptr),
      defense_(nullptr),
      stream_send_ctx_(nullptr),
      stream_recv_ctx_(nullptr),
      stream_enc_(nullptr),
      stream_dec_(nullptr),
      salt_{},
      orb_guard_seed_{},
      wide_send_key_{},
      wide_recv_key_{},
      wide_send_mesh_{},
      wide_recv_mesh_{},
      session_id_(session_id),
      local_id_(local_id),
      peer_id_(peer_id),
      local_platform_tag_(local_platform_tag),
      local_os_class_(local_os_class),
      stream_window_bytes_(normalize_window_bytes(stream_window_bytes)),
      epoch_interval_(epoch_interval == 0ULL ? QUENTRA_DEFAULT_EPOCH_INTERVAL : epoch_interval),
      send_seq_(0ULL),
      recv_seq_(0ULL),
      stream_send_seq_(0ULL),
      stream_recv_seq_(0ULL),
      local_planets_(0u),
      local_repr_len_(0u) {
    if (shared_secret == nullptr || shared_secret_len == 0u || session_salt == nullptr || local_id == peer_id) {
        return;
    }

    std::memcpy(salt_.data(), session_salt, QUENTRA_SALT_LEN);

    if (quentra_e2ee_create(
            profile_,
            shared_secret,
            shared_secret_len,
            salt_.data(),
            session_id_,
            local_id_,
            peer_id_,
            epoch_interval_,
            max_clock_skew_ms,
            &e2ee_) != QUENTRA_OK) {
        destroy();
        return;
    }

    if (quentra_defense_create(defense_lock_threshold, &defense_) != QUENTRA_OK) {
        destroy();
        return;
    }

    const uint8_t orb_dom[8] = {'M', 'E', 'S', 'H', '-', 'O', 'R', 'B'};
    if (quentra_keygen_derive_from_secret(
            shared_secret,
            shared_secret_len,
            salt_.data(),
            orb_dom,
            sizeof(orb_dom),
            16u,
            orb_guard_seed_.data()) != QUENTRA_OK) {
        destroy();
        return;
    }

    init_directional_wide(shared_secret, shared_secret_len, local_id_, peer_id_, wide_send_key_.data(), wide_send_mesh_);
    init_directional_wide(shared_secret, shared_secret_len, peer_id_, local_id_, wide_recv_key_.data(), wide_recv_mesh_);

    if (quentra_ctx_create(profile_, wide_send_key_.data(), QUENTRA_MASTER_KEY_LEN, &stream_send_ctx_) != QUENTRA_OK ||
        quentra_ctx_create(profile_, wide_recv_key_.data(), QUENTRA_MASTER_KEY_LEN, &stream_recv_ctx_) != QUENTRA_OK) {
        destroy();
        return;
    }

    if (quentra_stream_create(
            stream_send_ctx_,
            salt_.data(),
            wide_send_key_.data() + QUENTRA_MASTER_KEY_LEN,
            epoch_interval_,
            1,
            &stream_enc_) != QUENTRA_OK ||
        quentra_stream_create(
            stream_recv_ctx_,
            salt_.data(),
            wide_recv_key_.data() + QUENTRA_MASTER_KEY_LEN,
            epoch_interval_,
            0,
            &stream_dec_) != QUENTRA_OK) {
        destroy();
        return;
    }

    run_local_orbital_guard(0ULL, 1ULL);
    ready_ = true;
}

UnifiedMesh::~UnifiedMesh() noexcept {
    destroy();
}

bool UnifiedMesh::ready() const noexcept {
    return ready_;
}

void UnifiedMesh::init_directional_wide(
    const uint8_t *shared_secret,
    size_t shared_secret_len,
    uint64_t sender_id,
    uint64_t receiver_id,
    uint8_t out_wide_key[QUENTRA_WIDE_KEY_LEN],
    uint64_t out_wide_mesh[QUENTRA_WIDE_STATE_WORDS]
) noexcept {
    uint8_t dom_lo[28];
    uint8_t dom_hi[28];
    uint64_t rk_lo[QUENTRA_BLOCK_WORDS];
    uint64_t rk_hi[QUENTRA_BLOCK_WORDS];
    MeshZeroGuard dlo_guard{dom_lo, sizeof(dom_lo)};
    MeshZeroGuard dhi_guard{dom_hi, sizeof(dom_hi)};
    MeshZeroGuard rlo_guard{rk_lo, sizeof(rk_lo)};
    MeshZeroGuard rhi_guard{rk_hi, sizeof(rk_hi)};

    store_le64(dom_lo, session_id_);
    store_le64(dom_lo + 8u, sender_id);
    store_le64(dom_lo + 16u, receiver_id);
    store_le64(dom_lo + 20u, WIDE_MESH_TAG_LO);

    std::memcpy(dom_hi, dom_lo, 20u);
    store_le64(dom_hi + 20u, WIDE_MESH_TAG_HI);

    (void)quentra_keygen_derive_from_secret(
        shared_secret,
        shared_secret_len,
        salt_.data(),
        dom_lo,
        sizeof(dom_lo),
        32u,
        out_wide_key
    );

    (void)quentra_keygen_derive_from_secret(
        shared_secret,
        shared_secret_len,
        salt_.data(),
        dom_hi,
        sizeof(dom_hi),
        32u,
        out_wide_key + QUENTRA_MASTER_KEY_LEN
    );

    for (size_t i = 0u; i < 4u; ++i) {
        out_wide_mesh[i] = load_le64(out_wide_key + i * 8u);
        out_wide_mesh[i + 4u] = load_le64(salt_.data() + i * 8u);
        out_wide_mesh[i + 8u] = load_le64(out_wide_key + QUENTRA_MASTER_KEY_LEN + i * 8u);
        out_wide_mesh[i + 12u] = gf2_add_u64(out_wide_mesh[i], out_wide_mesh[i + 8u]);
        rk_lo[i] = out_wide_mesh[i];
        rk_lo[i + 4u] = out_wide_mesh[i + 4u];
        rk_hi[i] = out_wide_mesh[i + 8u];
        rk_hi[i + 4u] = out_wide_mesh[i + 12u];
    }

    uint64_t *lo = out_wide_mesh;
    uint64_t *hi = out_wide_mesh + QUENTRA_BLOCK_WORDS;

    quentra_lane_weave_round(lo, sender_id, receiver_id);
    quentra_asm_diffuse_mix(lo, hi);
    quentra_asm_permute_block(lo, rk_lo, 16u);
    quentra_lane_unweave_fold(hi, lo);
    quentra_asm_diffuse_mix(hi, rk_hi);
    quentra_asm_permute_block(hi, rk_hi, 16u);
}

void UnifiedMesh::advance_wide_mesh(
    uint64_t wide_mesh[QUENTRA_WIDE_STATE_WORDS],
    const uint8_t wide_key[QUENTRA_WIDE_KEY_LEN],
    uint64_t seq,
    uint64_t msg_ts
) noexcept {
    uint64_t rk_lo[QUENTRA_BLOCK_WORDS];
    uint64_t rk_hi[QUENTRA_BLOCK_WORDS];
    MeshZeroGuard rlo_guard{rk_lo, sizeof(rk_lo)};
    MeshZeroGuard rhi_guard{rk_hi, sizeof(rk_hi)};

    for (size_t i = 0u; i < 4u; ++i) {
        rk_lo[i] = load_le64(wide_key + i * 8u);
        rk_lo[i + 4u] = gf2_add_u64(wide_mesh[i], seq + static_cast<uint64_t>(i));
        rk_hi[i] = load_le64(wide_key + QUENTRA_MASTER_KEY_LEN + i * 8u);
        rk_hi[i + 4u] = gf2_add_u64(wide_mesh[i + 8u], msg_ts + static_cast<uint64_t>(i));
    }

    uint64_t *lo = wide_mesh;
    uint64_t *hi = wide_mesh + QUENTRA_BLOCK_WORDS;

    quentra_lane_weave_round(lo, seq, msg_ts);
    quentra_asm_diffuse_mix(lo, hi);
    quentra_asm_permute_block(lo, rk_lo, 12u);
    quentra_lane_unweave_fold(hi, lo);
    quentra_asm_diffuse_mix(hi, rk_hi);
    quentra_asm_permute_block(hi, rk_hi, 12u);
}

void UnifiedMesh::build_coupled_aad(
    const uint64_t wide_mesh[QUENTRA_WIDE_STATE_WORDS],
    const uint8_t *user_aad,
    size_t user_aad_len,
    uint8_t *out_buf
) const noexcept {
    for (size_t i = 0u; i < 4u; ++i) {
        store_le64(out_buf + i * 8u, wide_mesh[i]);
        store_le64(out_buf + 32u + i * 8u, wide_mesh[i + 8u]);
    }
    if (user_aad_len > 0u && user_aad != nullptr) {
        std::memcpy(out_buf + MESH_AAD_PREFIX_LEN, user_aad, user_aad_len);
    }
}

void UnifiedMesh::run_local_orbital_guard(uint64_t step_seq, uint64_t now_ms) noexcept {
    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    uint32_t score = 0u;
    if (defense_ != nullptr) {
        (void)quentra_defense_status(defense_, &lvl, &score);
    }

    const uint64_t defense_phase = (static_cast<uint64_t>(lvl) * SILVER_ODD) + static_cast<uint64_t>(score);

    quentra_orbital_ctx_t local_orb{};
    local_orb.platform_tag = local_platform_tag_ + defense_phase;
    local_orb.os_class = static_cast<uint32_t>(local_os_class_);
    local_orb.target = QUENTRA_TARGET_APP_STATE;
    local_orb.domain_id = session_id_;
    local_orb.window_step = step_seq;
    local_orb.ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;

    uint8_t orb_nonce[QUENTRA_NONCE_LEN] = {};
    store_le64(orb_nonce, local_platform_tag_);
    store_le64(orb_nonce + 8u, session_id_ + defense_phase);
    store_le64(orb_nonce + 16u, step_seq);

    quentra_orbital_key_t local_key{};
    uint8_t resolved_local[QUENTRA_MASTER_KEY_LEN] = {};
    MeshZeroGuard res_guard{resolved_local, sizeof(resolved_local)};

    if (quentra_orbital_derive_transient(orb_guard_seed_.data(), salt_.data(), orb_nonce, &local_orb, now_ms, &local_key) == QUENTRA_OK) {
        local_planets_ = local_key.planet_count;
        local_repr_len_ = local_key.repr_len;
        (void)quentra_orbital_resolve(&local_key, now_ms, 1, resolved_local);
    }
    quentra_orbital_wipe(&local_key);
    quentra_secure_zero(orb_nonce, sizeof(orb_nonce));
}

void UnifiedMesh::wipe_and_lock() noexcept {
    quentra_secure_zero(salt_.data(), salt_.size());
    quentra_secure_zero(orb_guard_seed_.data(), orb_guard_seed_.size());
    quentra_secure_zero(wide_send_key_.data(), wide_send_key_.size());
    quentra_secure_zero(wide_recv_key_.data(), wide_recv_key_.size());
    quentra_secure_zero(wide_send_mesh_, sizeof(wide_send_mesh_));
    quentra_secure_zero(wide_recv_mesh_, sizeof(wide_recv_mesh_));

    if (e2ee_ != nullptr) {
        quentra_e2ee_destroy(e2ee_);
        e2ee_ = nullptr;
    }
    if (stream_enc_ != nullptr) {
        quentra_stream_destroy(stream_enc_);
        stream_enc_ = nullptr;
    }
    if (stream_dec_ != nullptr) {
        quentra_stream_destroy(stream_dec_);
        stream_dec_ = nullptr;
    }
    if (stream_send_ctx_ != nullptr) {
        quentra_ctx_destroy(stream_send_ctx_);
        stream_send_ctx_ = nullptr;
    }
    if (stream_recv_ctx_ != nullptr) {
        quentra_ctx_destroy(stream_recv_ctx_);
        stream_recv_ctx_ = nullptr;
    }

    send_seq_ = 0ULL;
    recv_seq_ = 0ULL;
    stream_send_seq_ = 0ULL;
    stream_recv_seq_ = 0ULL;
    locked_ = true;
}

void UnifiedMesh::destroy() noexcept {
    wipe_and_lock();
    if (defense_ != nullptr) {
        quentra_defense_destroy(defense_);
        defense_ = nullptr;
    }
    session_id_ = 0ULL;
    local_id_ = 0ULL;
    peer_id_ = 0ULL;
    local_platform_tag_ = 0ULL;
    local_planets_ = 0u;
    local_repr_len_ = 0u;
    stream_window_bytes_ = 0u;
    ready_ = false;
}

quentra_status_t UnifiedMesh::seal(
    const uint8_t *aad,
    size_t aad_len,
    uint64_t now_ms,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_wire,
    size_t out_wire_cap,
    size_t *out_wire_len
) {
    if (!ready_ || locked_ || e2ee_ == nullptr) {
        return locked_ ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    if (defense_ != nullptr && quentra_defense_status(defense_, &lvl, nullptr) == QUENTRA_OK) {
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            wipe_and_lock();
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    std::vector<uint8_t> coupled_aad(MESH_AAD_PREFIX_LEN + aad_len);
    MeshZeroGuard aad_guard{coupled_aad.data(), coupled_aad.size()};
    build_coupled_aad(wide_send_mesh_, aad, aad_len, coupled_aad.data());

    const quentra_status_t st = quentra_e2ee_seal(
        e2ee_,
        coupled_aad.data(),
        coupled_aad.size(),
        now_ms,
        plaintext,
        plaintext_len,
        out_wire,
        out_wire_cap,
        out_wire_len
    );
    if (st == QUENTRA_OK) {
        advance_wide_mesh(wide_send_mesh_, wide_send_key_.data(), send_seq_, now_ms);
        ++send_seq_;
    }

    return st;
}

quentra_status_t UnifiedMesh::open(
    const uint8_t *wire,
    size_t wire_len,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t now_ms,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) {
    if (!ready_ || locked_ || e2ee_ == nullptr) {
        return locked_ ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    if (defense_ != nullptr && quentra_defense_status(defense_, &lvl, nullptr) == QUENTRA_OK) {
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            wipe_and_lock();
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    run_local_orbital_guard(recv_seq_, now_ms);

    std::vector<uint8_t> coupled_aad(MESH_AAD_PREFIX_LEN + aad_len);
    MeshZeroGuard aad_guard{coupled_aad.data(), coupled_aad.size()};
    build_coupled_aad(wide_recv_mesh_, aad, aad_len, coupled_aad.data());

    const quentra_status_t st = quentra_e2ee_open(
        e2ee_,
        wire,
        wire_len,
        coupled_aad.data(),
        coupled_aad.size(),
        now_ms,
        defense_,
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len
    );

    if (st == QUENTRA_OK && wire_len >= QUENTRA_E2EE_WIRE_OVERHEAD) {
        const uint64_t msg_ts = load_le64(wire + 8u);
        advance_wide_mesh(wide_recv_mesh_, wide_recv_key_.data(), recv_seq_, msg_ts);
        ++recv_seq_;
        return QUENTRA_OK;
    }

    if (defense_ != nullptr && quentra_defense_status(defense_, &lvl, nullptr) == QUENTRA_OK) {
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            wipe_and_lock();
        }
    }

    return st;
}

quentra_status_t UnifiedMesh::stream_push(
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    bool is_final,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    if (!ready_ || locked_ || stream_enc_ == nullptr) {
        return locked_ ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > static_cast<size_t>(stream_window_bytes_)) {
        return QUENTRA_ERR_OVERFLOW;
    }

    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    if (defense_ != nullptr && quentra_defense_status(defense_, &lvl, nullptr) == QUENTRA_OK) {
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            wipe_and_lock();
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    std::vector<uint8_t> coupled_aad(MESH_AAD_PREFIX_LEN + aad_len);
    MeshZeroGuard aad_guard{coupled_aad.data(), coupled_aad.size()};
    build_coupled_aad(wide_send_mesh_, aad, aad_len, coupled_aad.data());

    const quentra_status_t st = quentra_stream_push_chunk(
        stream_enc_,
        coupled_aad.data(),
        coupled_aad.size(),
        plaintext,
        plaintext_len,
        is_final ? 1 : 0,
        out_packet,
        out_packet_cap,
        out_packet_len
    );
    if (st == QUENTRA_OK) {
        advance_wide_mesh(wide_send_mesh_, wide_send_key_.data(), stream_send_seq_, static_cast<uint64_t>(plaintext_len));
        ++stream_send_seq_;
    }

    return st;
}

quentra_status_t UnifiedMesh::stream_pull(
    const uint8_t *packet,
    size_t packet_len,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t now_ms,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int *out_is_final
) {
    if (!ready_ || locked_ || stream_dec_ == nullptr) {
        return locked_ ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    if (defense_ != nullptr && quentra_defense_status(defense_, &lvl, nullptr) == QUENTRA_OK) {
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            wipe_and_lock();
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    run_local_orbital_guard(stream_recv_seq_, now_ms);

    std::vector<uint8_t> coupled_aad(MESH_AAD_PREFIX_LEN + aad_len);
    MeshZeroGuard aad_guard{coupled_aad.data(), coupled_aad.size()};
    build_coupled_aad(wide_recv_mesh_, aad, aad_len, coupled_aad.data());

    const quentra_status_t st = quentra_stream_pull_chunk(
        stream_dec_,
        packet,
        packet_len,
        coupled_aad.data(),
        coupled_aad.size(),
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len,
        out_is_final
    );

    if (defense_ != nullptr) {
        (void)quentra_defense_record_event(defense_, st, 0ULL, &lvl, nullptr);
    }

    if (st == QUENTRA_OK) {
        const uint64_t pt_bytes = (out_plaintext_len != nullptr) ? static_cast<uint64_t>(*out_plaintext_len) : 0ULL;
        advance_wide_mesh(wide_recv_mesh_, wide_recv_key_.data(), stream_recv_seq_, pt_bytes);
        ++stream_recv_seq_;
        return QUENTRA_OK;
    }

    if (lvl == QUENTRA_DEFENSE_LOCKED) {
        wipe_and_lock();
    }

    return st;
}

quentra_status_t UnifiedMesh::status(
    quentra_defense_level_t *out_level,
    uint32_t *out_score,
    uint64_t *out_send_epoch,
    uint64_t *out_recv_epoch,
    uint32_t *out_local_planets,
    uint32_t *out_local_repr_len,
    uint32_t *out_window_bytes
) const noexcept {
    if (defense_ != nullptr) {
        (void)quentra_defense_status(defense_, out_level, out_score);
    } else {
        if (out_level != nullptr) {
            *out_level = locked_ ? QUENTRA_DEFENSE_LOCKED : QUENTRA_DEFENSE_NORMAL;
        }
        if (out_score != nullptr) {
            *out_score = 0u;
        }
    }

    if (e2ee_ != nullptr) {
        (void)quentra_e2ee_epochs(e2ee_, out_send_epoch, out_recv_epoch);
    } else {
        if (out_send_epoch != nullptr) {
            *out_send_epoch = 0ULL;
        }
        if (out_recv_epoch != nullptr) {
            *out_recv_epoch = 0ULL;
        }
    }

    if (out_local_planets != nullptr) {
        *out_local_planets = local_planets_;
    }
    if (out_local_repr_len != nullptr) {
        *out_local_repr_len = local_repr_len_;
    }
    if (out_window_bytes != nullptr) {
        *out_window_bytes = stream_window_bytes_;
    }
    return QUENTRA_OK;
}

}

struct quentra_unified_mesh_s {
    quentra::UnifiedMesh mesh;

    quentra_unified_mesh_s(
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
    ) noexcept
        : mesh(
              profile,
              shared_secret,
              shared_secret_len,
              session_salt,
              session_id,
              local_id,
              peer_id,
              local_platform_tag,
              local_os_class,
              stream_window_bytes,
              epoch_interval,
              max_clock_skew_ms,
              defense_lock_threshold) {}
};

extern "C" {

quentra_status_t quentra_unified_mesh_create(
    quentra_profile_t        profile,
    const uint8_t           *shared_secret,
    size_t                   shared_secret_len,
    const uint8_t            session_salt[QUENTRA_SALT_LEN],
    uint64_t                 session_id,
    uint64_t                 local_id,
    uint64_t                 peer_id,
    uint64_t                 local_platform_tag,
    quentra_os_class_t       local_os_class,
    uint32_t                 stream_window_bytes,
    uint64_t                 epoch_interval,
    uint64_t                 max_clock_skew_ms,
    uint32_t                 defense_lock_threshold,
    quentra_unified_mesh_t **out_mesh
) {
    if (shared_secret == nullptr || shared_secret_len == 0u || session_salt == nullptr || out_mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (local_id == peer_id) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_unified_mesh_t *m = new (std::nothrow) quentra_unified_mesh_s(
        profile,
        shared_secret,
        shared_secret_len,
        session_salt,
        session_id,
        local_id,
        peer_id,
        local_platform_tag,
        local_os_class,
        stream_window_bytes,
        epoch_interval,
        max_clock_skew_ms,
        defense_lock_threshold
    );
    if (m == nullptr) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (!m->mesh.ready()) {
        delete m;
        return QUENTRA_ERR_STATE_INVALID;
    }

    *out_mesh = m;
    return QUENTRA_OK;
}

quentra_status_t quentra_unified_mesh_seal(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    const uint8_t          *plaintext,
    size_t                  plaintext_len,
    uint8_t                *out_wire,
    size_t                  out_wire_cap,
    size_t                 *out_wire_len
) {
    if (mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return mesh->mesh.seal(
            aad,
            aad_len,
            now_ms,
            plaintext,
            plaintext_len,
            out_wire,
            out_wire_cap,
            out_wire_len
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_unified_mesh_open(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *wire,
    size_t                  wire_len,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    uint8_t                *out_plaintext,
    size_t                  out_plaintext_cap,
    size_t                 *out_plaintext_len
) {
    if (mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return mesh->mesh.open(
            wire,
            wire_len,
            aad,
            aad_len,
            now_ms,
            out_plaintext,
            out_plaintext_cap,
            out_plaintext_len
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_unified_mesh_stream_push(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *aad,
    size_t                  aad_len,
    const uint8_t          *plaintext,
    size_t                  plaintext_len,
    int                     is_final,
    uint8_t                *out_packet,
    size_t                  out_packet_cap,
    size_t                 *out_packet_len
) {
    if (mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return mesh->mesh.stream_push(
            aad,
            aad_len,
            plaintext,
            plaintext_len,
            is_final != 0,
            out_packet,
            out_packet_cap,
            out_packet_len
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_unified_mesh_stream_pull(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *packet,
    size_t                  packet_len,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    uint8_t                *out_plaintext,
    size_t                  out_plaintext_cap,
    size_t                 *out_plaintext_len,
    int                    *out_is_final
) {
    if (mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return mesh->mesh.stream_pull(
            packet,
            packet_len,
            aad,
            aad_len,
            now_ms,
            out_plaintext,
            out_plaintext_cap,
            out_plaintext_len,
            out_is_final
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_unified_mesh_status(
    const quentra_unified_mesh_t *mesh,
    quentra_defense_level_t      *out_level,
    uint32_t                     *out_score,
    uint64_t                     *out_send_epoch,
    uint64_t                     *out_recv_epoch,
    uint32_t                     *out_local_planets,
    uint32_t                     *out_local_repr_len,
    uint32_t                     *out_window_bytes
) {
    if (mesh == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return mesh->mesh.status(
        out_level,
        out_score,
        out_send_epoch,
        out_recv_epoch,
        out_local_planets,
        out_local_repr_len,
        out_window_bytes
    );
}

void quentra_unified_mesh_destroy(quentra_unified_mesh_t *mesh) {
    if (mesh == nullptr) {
        return;
    }
    mesh->mesh.destroy();
    delete mesh;
}

}
