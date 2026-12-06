#include "quentra_e2ee_session.hpp"

#include <cstring>
#include <new>
#include <vector>

namespace quentra {

namespace {

struct E2EEZeroGuard {
    void *ptr;
    size_t len;

    ~E2EEZeroGuard() noexcept {
        quentra_secure_zero(ptr, len);
    }
};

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

void build_dir_domain(
    uint64_t session_id,
    uint64_t sender_id,
    uint64_t receiver_id,
    uint8_t out_dom[36]
) noexcept {
    const uint8_t tag[12] = {'Q', 'T', 'R', '-', 'E', '2', 'E', 'E', '-', 'D', 'I', 'R'};
    std::memcpy(out_dom, tag, sizeof(tag));
    store_le64(out_dom + 12u, session_id);
    store_le64(out_dom + 20u, sender_id);
    store_le64(out_dom + 28u, receiver_id);
}

void build_msg_aad(
    uint64_t session_id,
    uint64_t sender_id,
    uint64_t receiver_id,
    uint64_t seq,
    uint64_t epoch,
    uint64_t timestamp_ms,
    const uint8_t *user_aad,
    size_t user_aad_len,
    std::vector<uint8_t> &out_aad
) {
    out_aad.resize(48u + user_aad_len);
    store_le64(out_aad.data(), session_id);
    store_le64(out_aad.data() + 8u, sender_id);
    store_le64(out_aad.data() + 16u, receiver_id);
    store_le64(out_aad.data() + 24u, seq);
    store_le64(out_aad.data() + 32u, epoch);
    store_le64(out_aad.data() + 40u, timestamp_ms);
    if (user_aad_len > 0u && user_aad != nullptr) {
        std::memcpy(out_aad.data() + 48u, user_aad, user_aad_len);
    }
}

}

E2EESession::E2EESession(
    quentra_profile_t profile,
    const uint8_t *shared_secret,
    size_t shared_secret_len,
    const uint8_t session_salt[QUENTRA_SALT_LEN],
    uint64_t session_id,
    uint64_t local_id,
    uint64_t peer_id,
    uint64_t epoch_interval,
    uint64_t max_clock_skew_ms
) noexcept
    : profile_(profile),
      ready_(false),
      salt_{},
      send_master_{},
      recv_master_{},
      session_id_(session_id),
      local_id_(local_id),
      peer_id_(peer_id),
      send_seq_(0ULL),
      recv_seq_(0ULL),
      send_epoch_(0ULL),
      recv_epoch_(0ULL),
      epoch_interval_(epoch_interval == 0ULL ? QUENTRA_DEFAULT_EPOCH_INTERVAL : epoch_interval),
      max_clock_skew_ms_(max_clock_skew_ms == 0ULL ? QUENTRA_E2EE_DEFAULT_SKEW_MS : max_clock_skew_ms) {
    if (shared_secret == nullptr || shared_secret_len == 0u || session_salt == nullptr || local_id == peer_id) {
        return;
    }
    if (profile != QUENTRA_PROFILE_HYBRID_EXPERIMENTAL &&
        profile != QUENTRA_PROFILE_PQ_STANDARD &&
        profile != QUENTRA_PROFILE_WASM_LIGHT) {
        return;
    }

    std::memcpy(salt_.data(), session_salt, QUENTRA_SALT_LEN);

    uint8_t send_dom[36];
    uint8_t recv_dom[36];
    E2EEZeroGuard sd_guard{send_dom, sizeof(send_dom)};
    E2EEZeroGuard rd_guard{recv_dom, sizeof(recv_dom)};

    build_dir_domain(session_id_, local_id_, peer_id_, send_dom);
    build_dir_domain(session_id_, peer_id_, local_id_, recv_dom);

    if (quentra_keygen_derive_from_secret(
            shared_secret, shared_secret_len, salt_.data(), send_dom, sizeof(send_dom), 64u, send_master_.data()) != QUENTRA_OK) {
        destroy();
        return;
    }
    if (quentra_keygen_derive_from_secret(
            shared_secret, shared_secret_len, salt_.data(), recv_dom, sizeof(recv_dom), 64u, recv_master_.data()) != QUENTRA_OK) {
        destroy();
        return;
    }

    ready_ = true;
}

E2EESession::~E2EESession() noexcept {
    destroy();
}

bool E2EESession::ready() const noexcept {
    return ready_;
}

uint64_t E2EESession::send_epoch() const noexcept {
    return send_epoch_;
}

uint64_t E2EESession::recv_epoch() const noexcept {
    return recv_epoch_;
}

void E2EESession::destroy() noexcept {
    quentra_secure_zero(salt_.data(), salt_.size());
    quentra_secure_zero(send_master_.data(), send_master_.size());
    quentra_secure_zero(recv_master_.data(), recv_master_.size());
    session_id_ = 0ULL;
    local_id_ = 0ULL;
    peer_id_ = 0ULL;
    send_seq_ = 0ULL;
    recv_seq_ = 0ULL;
    send_epoch_ = 0ULL;
    recv_epoch_ = 0ULL;
    ready_ = false;
}

quentra_status_t E2EESession::ratchet_direction(bool is_send) noexcept {
    uint8_t next_key[QUENTRA_MASTER_KEY_LEN];
    uint8_t dom[24];
    E2EEZeroGuard nk_guard{next_key, sizeof(next_key)};
    E2EEZeroGuard dom_guard{dom, sizeof(dom)};

    const uint64_t cur_epoch = is_send ? send_epoch_ : recv_epoch_;
    const uint64_t dir_sender = is_send ? local_id_ : peer_id_;
    store_le64(dom, session_id_);
    store_le64(dom + 8u, cur_epoch);
    store_le64(dom + 16u, dir_sender);

    uint8_t *target = is_send ? send_master_.data() : recv_master_.data();
    const quentra_status_t st = quentra_keygen_derive_from_secret(
        target,
        QUENTRA_MASTER_KEY_LEN,
        salt_.data(),
        dom,
        sizeof(dom),
        4u,
        next_key
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    quentra_secure_zero(target, QUENTRA_MASTER_KEY_LEN);
    std::memcpy(target, next_key, QUENTRA_MASTER_KEY_LEN);
    if (is_send) {
        ++send_epoch_;
    } else {
        ++recv_epoch_;
    }
    return QUENTRA_OK;
}

quentra_status_t E2EESession::seal(
    const uint8_t *aad,
    size_t aad_len,
    uint64_t now_ms,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_wire,
    size_t out_wire_cap,
    size_t *out_wire_len
) {
    if (!ready_) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (out_wire == nullptr || out_wire_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > 0u && plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    const size_t pkt_req = quentra_packet_required_size(static_cast<uint64_t>(plaintext_len));
    if (pkt_req == 0u || pkt_req > (SIZE_MAX - QUENTRA_E2EE_WIRE_OVERHEAD)) {
        return QUENTRA_ERR_OVERFLOW;
    }
    const size_t total_req = QUENTRA_E2EE_WIRE_OVERHEAD + pkt_req;
    if (out_wire_cap < total_req) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t msg_nonce[QUENTRA_NONCE_LEN];
    E2EEZeroGuard nonce_guard{msg_nonce, sizeof(msg_nonce)};
    const quentra_status_t rng_st = quentra_csprng_bytes(msg_nonce, sizeof(msg_nonce));
    if (rng_st != QUENTRA_OK) {
        return rng_st;
    }

    std::vector<uint8_t> full_aad;
    build_msg_aad(session_id_, local_id_, peer_id_, send_seq_, send_epoch_, now_ms, aad, aad_len, full_aad);
    E2EEZeroGuard aad_guard{full_aad.data(), full_aad.size()};

    quentra_ctx_t *ctx = nullptr;
    quentra_status_t st = quentra_ctx_create(profile_, send_master_.data(), QUENTRA_MASTER_KEY_LEN, &ctx);
    if (st != QUENTRA_OK) {
        return st;
    }

    size_t pkt_written = 0u;
    st = quentra_ctx_seal(
        ctx,
        salt_.data(),
        msg_nonce,
        full_aad.data(),
        full_aad.size(),
        plaintext,
        plaintext_len,
        out_wire + QUENTRA_E2EE_WIRE_OVERHEAD,
        out_wire_cap - QUENTRA_E2EE_WIRE_OVERHEAD,
        &pkt_written
    );
    quentra_ctx_destroy(ctx);
    if (st != QUENTRA_OK) {
        return st;
    }

    store_le64(out_wire, send_seq_);
    store_le64(out_wire + 8u, now_ms);
    *out_wire_len = QUENTRA_E2EE_WIRE_OVERHEAD + pkt_written;

    ++send_seq_;
    if ((send_seq_ % epoch_interval_) == 0ULL) {
        return ratchet_direction(true);
    }

    return QUENTRA_OK;
}

quentra_status_t E2EESession::open(
    const uint8_t *wire,
    size_t wire_len,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t now_ms,
    quentra_defense_t *def,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) {
    if (!ready_) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (wire == nullptr || out_plaintext_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    if (def != nullptr) {
        quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
        const quentra_status_t dst = quentra_defense_status(def, &lvl, nullptr);
        if (dst != QUENTRA_OK) {
            return dst;
        }
        if (lvl == QUENTRA_DEFENSE_LOCKED) {
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    if (wire_len < QUENTRA_E2EE_WIRE_OVERHEAD + QUENTRA_MIN_PACKET_LEN) {
        if (def != nullptr) {
            (void)quentra_defense_record_event(def, QUENTRA_ERR_TRUNCATED_PACKET, 0ULL, nullptr, nullptr);
        }
        return QUENTRA_ERR_TRUNCATED_PACKET;
    }

    const uint64_t seq = load_le64(wire);
    const uint64_t msg_ts = load_le64(wire + 8u);

    if (seq != recv_seq_) {
        if (def != nullptr) {
            (void)quentra_defense_record_event(def, QUENTRA_ERR_STREAM_SEQUENCE, 0ULL, nullptr, nullptr);
        }
        return QUENTRA_ERR_STREAM_SEQUENCE;
    }

    if ((msg_ts + max_clock_skew_ms_ < now_ms) || (msg_ts > now_ms + max_clock_skew_ms_)) {
        if (def != nullptr) {
            (void)quentra_defense_record_event(def, QUENTRA_ERR_ORBITAL_EXPIRED, 0ULL, nullptr, nullptr);
        }
        return QUENTRA_ERR_ORBITAL_EXPIRED;
    }

    std::vector<uint8_t> full_aad;
    build_msg_aad(session_id_, peer_id_, local_id_, seq, recv_epoch_, msg_ts, aad, aad_len, full_aad);
    E2EEZeroGuard aad_guard{full_aad.data(), full_aad.size()};

    quentra_orbital_ctx_t orb_ctx{};
    orb_ctx.platform_tag = session_id_ + local_id_;
    orb_ctx.os_class = static_cast<uint32_t>(quentra_detect_os_class());
    orb_ctx.target = QUENTRA_TARGET_APP_STATE;
    orb_ctx.domain_id = peer_id_;
    orb_ctx.window_step = seq;
    const uint64_t abs_skew = (now_ms >= msg_ts) ? (now_ms - msg_ts) : (msg_ts - now_ms);
    orb_ctx.ttl_ms = max_clock_skew_ms_ + 1ULL;

    const uint64_t window_start = (now_ms >= abs_skew) ? (now_ms - abs_skew) : now_ms;

    const quentra_status_t st = quentra_orbital_open_with_ttl(
        profile_,
        recv_master_.data(),
        &orb_ctx,
        window_start,
        now_ms,
        wire + QUENTRA_E2EE_WIRE_OVERHEAD,
        wire_len - QUENTRA_E2EE_WIRE_OVERHEAD,
        full_aad.data(),
        full_aad.size(),
        def,
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    ++recv_seq_;
    if ((recv_seq_ % epoch_interval_) == 0ULL) {
        return ratchet_direction(false);
    }

    return QUENTRA_OK;
}

}

struct quentra_e2ee_s {
    quentra::E2EESession session;

    quentra_e2ee_s(
        quentra_profile_t profile,
        const uint8_t *shared_secret,
        size_t shared_secret_len,
        const uint8_t session_salt[QUENTRA_SALT_LEN],
        uint64_t session_id,
        uint64_t local_id,
        uint64_t peer_id,
        uint64_t epoch_interval,
        uint64_t max_clock_skew_ms
    ) noexcept
        : session(profile, shared_secret, shared_secret_len, session_salt, session_id, local_id, peer_id, epoch_interval, max_clock_skew_ms) {}
};

extern "C" {

quentra_status_t quentra_e2ee_create(
    quentra_profile_t  profile,
    const uint8_t     *shared_secret,
    size_t             shared_secret_len,
    const uint8_t      session_salt[QUENTRA_SALT_LEN],
    uint64_t           session_id,
    uint64_t           local_id,
    uint64_t           peer_id,
    uint64_t           epoch_interval,
    uint64_t           max_clock_skew_ms,
    quentra_e2ee_t   **out_e2ee
) {
    if (shared_secret == nullptr || shared_secret_len == 0u || session_salt == nullptr || out_e2ee == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (local_id == peer_id) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    quentra_e2ee_t *e = new (std::nothrow) quentra_e2ee_s(
        profile,
        shared_secret,
        shared_secret_len,
        session_salt,
        session_id,
        local_id,
        peer_id,
        epoch_interval,
        max_clock_skew_ms
    );
    if (e == nullptr) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (!e->session.ready()) {
        delete e;
        return QUENTRA_ERR_STATE_INVALID;
    }
    *out_e2ee = e;
    return QUENTRA_OK;
}

quentra_status_t quentra_e2ee_seal(
    quentra_e2ee_t *e2ee,
    const uint8_t  *aad,
    size_t          aad_len,
    uint64_t        now_ms,
    const uint8_t  *plaintext,
    size_t          plaintext_len,
    uint8_t        *out_wire,
    size_t          out_wire_cap,
    size_t         *out_wire_len
) {
    if (e2ee == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return e2ee->session.seal(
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

quentra_status_t quentra_e2ee_open(
    quentra_e2ee_t    *e2ee,
    const uint8_t     *wire,
    size_t             wire_len,
    const uint8_t     *aad,
    size_t             aad_len,
    uint64_t           now_ms,
    quentra_defense_t *def,
    uint8_t           *out_plaintext,
    size_t             out_plaintext_cap,
    size_t            *out_plaintext_len
) {
    if (e2ee == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return e2ee->session.open(
            wire,
            wire_len,
            aad,
            aad_len,
            now_ms,
            def,
            out_plaintext,
            out_plaintext_cap,
            out_plaintext_len
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_e2ee_epochs(
    const quentra_e2ee_t *e2ee,
    uint64_t             *out_send_epoch,
    uint64_t             *out_recv_epoch
) {
    if (e2ee == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (out_send_epoch != nullptr) {
        *out_send_epoch = e2ee->session.send_epoch();
    }
    if (out_recv_epoch != nullptr) {
        *out_recv_epoch = e2ee->session.recv_epoch();
    }
    return QUENTRA_OK;
}

void quentra_e2ee_destroy(quentra_e2ee_t *e2ee) {
    if (e2ee == nullptr) {
        return;
    }
    e2ee->session.destroy();
    delete e2ee;
}

}
