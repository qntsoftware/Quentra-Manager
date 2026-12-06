#include "quentra_engine.hpp"

#include <cstring>
#include <new>
#include <vector>

namespace quentra {

namespace {

constexpr uint64_t DOMAIN_STREAM      = 0x5154525354524D33ULL;
constexpr uint64_t DOMAIN_MAC_HDR     = 0x5154524D41434834ULL;
constexpr uint64_t DOMAIN_MAC_AAD     = 0x5154524D41434135ULL;
constexpr uint64_t DOMAIN_MAC_CT      = 0x5154524D41434336ULL;
constexpr uint64_t DOMAIN_MAC_STRM    = 0x5154524D41435338ULL;
constexpr uint64_t SILVER_RATIO_ODD   = 0x6A09E667F3BCC909ULL;
constexpr uint64_t GOLDEN_RATIO_ODD   = 0x9E3779B97F4A7C15ULL;

struct ZeroScope {
    void *ptr;
    size_t len;

    ~ZeroScope() noexcept {
        quentra_secure_zero(ptr, len);
    }
};

uint64_t gf2_add_u64(uint64_t a, uint64_t b) noexcept {
    return (a | b) - (a & b);
}

bool is_supported_profile(quentra_profile_t profile) noexcept {
    return profile == QUENTRA_PROFILE_HYBRID_EXPERIMENTAL ||
           profile == QUENTRA_PROFILE_PQ_STANDARD ||
           profile == QUENTRA_PROFILE_WASM_LIGHT;
}

uint32_t rounds_for_profile(quentra_profile_t profile) noexcept {
    switch (profile) {
        case QUENTRA_PROFILE_PQ_STANDARD:
            return 20u;
        case QUENTRA_PROFILE_WASM_LIGHT:
            return 12u;
        case QUENTRA_PROFILE_HYBRID_EXPERIMENTAL:
        default:
            return 16u;
    }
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

void apply_keystream_raw(
    const uint64_t enc_key[QUENTRA_BLOCK_WORDS],
    const uint8_t *salt,
    const uint8_t *nonce,
    const uint8_t *input,
    size_t len,
    uint8_t *output,
    uint32_t rounds,
    bool encrypt
) noexcept {
    uint64_t init_block[QUENTRA_BLOCK_WORDS];
    uint64_t work_block[QUENTRA_BLOCK_WORDS];
    uint8_t keystream[32];
    ZeroScope init_guard{init_block, sizeof(init_block)};
    ZeroScope work_guard{work_block, sizeof(work_block)};
    ZeroScope ks_guard{keystream, sizeof(keystream)};

    uint64_t counter = 0u;
    size_t offset = 0u;

    while (offset < len) {
        init_block[0] = load_le64(nonce);
        init_block[1] = load_le64(nonce + 8u);
        init_block[2] = load_le64(nonce + 16u);
        init_block[3] = load_le64(salt);
        init_block[4] = load_le64(salt + 8u);
        init_block[5] = load_le64(salt + 16u);
        init_block[6] = counter * SILVER_RATIO_ODD;
        init_block[7] = gf2_add_u64(DOMAIN_STREAM, load_le64(salt + 24u)) + counter;
        ++counter;

        std::memcpy(work_block, init_block, QUENTRA_BLOCK_BYTES);
        quentra_lane_weave_round(work_block, init_block[3], init_block[6]);
        quentra_asm_permute_block(work_block, enc_key, rounds);
        quentra_asm_diffuse_mix(work_block, init_block);

        for (size_t i = 0u; i < 4u; ++i) {
            store_le64(keystream + i * 8u, work_block[i]);
        }

        const size_t chunk = (len - offset < 32u) ? (len - offset) : 32u;
        for (size_t i = 0u; i < chunk; ++i) {
            if (encrypt) {
                output[offset + i] = static_cast<uint8_t>(input[offset + i] + keystream[i]);
            } else {
                output[offset + i] = static_cast<uint8_t>(input[offset + i] - keystream[i]);
            }
        }
        offset += chunk;
    }
}

void build_tag_chain(
    quentra_tag_chain_t *chain,
    const uint64_t mac_key[QUENTRA_BLOCK_WORDS],
    const uint8_t *header_bytes,
    const uint8_t *stream_ctx,
    size_t stream_ctx_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    uint32_t rounds
) noexcept {
    quentra_tag_chain_init(chain, mac_key, DOMAIN_MAC_HDR, rounds);
    quentra_tag_chain_absorb(chain, DOMAIN_MAC_HDR, header_bytes, QUENTRA_HEADER_LEN);
    if (stream_ctx != nullptr && stream_ctx_len > 0u) {
        quentra_tag_chain_absorb(chain, DOMAIN_MAC_STRM, stream_ctx, stream_ctx_len);
    }
    quentra_tag_chain_absorb(chain, DOMAIN_MAC_AAD, aad, aad_len);
    quentra_tag_chain_absorb(chain, DOMAIN_MAC_CT, ciphertext, ciphertext_len);
}

}

Engine::Engine(quentra_profile_t profile, const uint8_t *master_key) noexcept
    : profile_(profile),
      state_(EngineState::Uninitialized),
      master_key_{} {
    if (master_key != nullptr && is_supported_profile(profile)) {
        std::memcpy(master_key_.data(), master_key, QUENTRA_MASTER_KEY_LEN);
        state_ = EngineState::Ready;
    }
}

Engine::~Engine() noexcept {
    destroy();
}

EngineState Engine::state() const noexcept {
    return state_;
}

quentra_profile_t Engine::profile() const noexcept {
    return profile_;
}

uint32_t Engine::round_count() const noexcept {
    return rounds_for_profile(profile_);
}

const uint8_t *Engine::master_key_data() const noexcept {
    return master_key_.data();
}

quentra_status_t Engine::register_nonce(const uint8_t *nonce) {
    NonceKey nk{};
    std::memcpy(nk.bytes.data(), nonce, QUENTRA_NONCE_LEN);
    if (used_nonces_.find(nk) != used_nonces_.end()) {
        return QUENTRA_ERR_NONCE_REUSE;
    }
    used_nonces_.insert(nk);
    return QUENTRA_OK;
}

void Engine::destroy() noexcept {
    quentra_secure_zero(master_key_.data(), master_key_.size());
    used_nonces_.clear();
    state_ = EngineState::Destroyed;
}

quentra_status_t Engine::seal(
    const uint8_t *salt,
    const uint8_t *nonce,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    if (salt == nullptr || nonce == nullptr || out_packet == nullptr || out_packet_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > 0u && plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (state_ != EngineState::Ready) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (plaintext_len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return QUENTRA_ERR_OVERFLOW;
    }

    const size_t required = quentra_packet_required_size(static_cast<uint64_t>(plaintext_len));
    if (required == 0u) {
        return QUENTRA_ERR_OVERFLOW;
    }
    if (out_packet_cap < required) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    std::vector<uint8_t> ct(plaintext_len);
    ZeroScope ct_guard{ct.empty() ? nullptr : ct.data(), ct.size()};

    const quentra_status_t nonce_st = register_nonce(nonce);
    if (nonce_st != QUENTRA_OK) {
        return nonce_st;
    }

    state_ = EngineState::Sealing;

    quentra_header_t hdr{};
    hdr.magic[0] = QUENTRA_MAGIC_0;
    hdr.magic[1] = QUENTRA_MAGIC_1;
    hdr.magic[2] = QUENTRA_MAGIC_2;
    hdr.magic[3] = QUENTRA_MAGIC_3;
    hdr.version = QUENTRA_PROTOCOL_VERSION;
    hdr.profile = static_cast<uint8_t>(profile_);
    hdr.flags = (aad_len > 0u) ? QUENTRA_FLAG_HAS_AAD : QUENTRA_FLAG_NONE;
    std::memcpy(hdr.salt, salt, QUENTRA_SALT_LEN);
    std::memcpy(hdr.nonce, nonce, QUENTRA_NONCE_LEN);
    hdr.ciphertext_len = static_cast<uint64_t>(plaintext_len);

    uint64_t enc_key[QUENTRA_BLOCK_WORDS];
    uint64_t mac_key[QUENTRA_BLOCK_WORDS];
    uint8_t tag[QUENTRA_TAG_LEN] = {};
    ZeroScope enc_guard{enc_key, sizeof(enc_key)};
    ZeroScope mac_guard{mac_key, sizeof(mac_key)};
    ZeroScope tag_guard{tag, sizeof(tag)};

    const uint32_t rounds = round_count();
    quentra_domain_bind_keys(
        master_key_.data(),
        profile_,
        salt,
        nonce,
        hdr.flags,
        0ULL,
        aad,
        aad_len,
        rounds,
        enc_key,
        mac_key
    );

    if (plaintext_len > 0u) {
        apply_keystream_raw(enc_key, salt, nonce, plaintext, plaintext_len, ct.data(), rounds, true);
    }

    size_t written = 0u;
    const quentra_status_t st = quentra_envelope_encode(
        &hdr,
        ct.empty() ? nullptr : ct.data(),
        tag,
        out_packet,
        out_packet_cap,
        &written
    );
    if (st != QUENTRA_OK) {
        state_ = EngineState::Ready;
        return st;
    }

    quentra_tag_chain_t chain{};
    build_tag_chain(
        &chain,
        mac_key,
        out_packet,
        nullptr,
        0u,
        aad,
        aad_len,
        ct.empty() ? nullptr : ct.data(),
        ct.size(),
        rounds
    );
    quentra_tag_chain_finalize(
        &chain,
        static_cast<uint64_t>(aad_len),
        static_cast<uint64_t>(ct.size()),
        0ULL,
        tag
    );

    std::memcpy(out_packet + QUENTRA_HEADER_LEN + plaintext_len, tag, QUENTRA_TAG_LEN);
    *out_packet_len = written;
    state_ = EngineState::Ready;
    return QUENTRA_OK;
}

quentra_status_t Engine::open(
    const uint8_t *packet,
    size_t packet_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) noexcept {
    if (packet == nullptr || out_plaintext_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (state_ != EngineState::Ready) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    quentra_packet_view_t view{};
    const quentra_status_t decode_st = quentra_envelope_decode(packet, packet_len, &view);
    if (decode_st != QUENTRA_OK) {
        return decode_st;
    }
    if (view.header.profile != static_cast<uint8_t>(profile_)) {
        return QUENTRA_ERR_UNSUPPORTED_PROF;
    }
    if ((view.header.flags & QUENTRA_FLAG_STREAM_CHUNK) != 0u) {
        return QUENTRA_ERR_INVALID_FLAGS;
    }

    const bool has_aad_flag = (view.header.flags & QUENTRA_FLAG_HAS_AAD) != 0u;
    if (has_aad_flag != (aad_len > 0u)) {
        return QUENTRA_ERR_AUTH_FAILED;
    }

    const size_t ct_len = static_cast<size_t>(view.header.ciphertext_len);
    if (ct_len > 0u && out_plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (out_plaintext_cap < ct_len) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    state_ = EngineState::Verifying;

    uint64_t enc_key[QUENTRA_BLOCK_WORDS];
    uint64_t mac_key[QUENTRA_BLOCK_WORDS];
    ZeroScope enc_guard{enc_key, sizeof(enc_key)};
    ZeroScope mac_guard{mac_key, sizeof(mac_key)};

    const uint32_t rounds = round_count();
    quentra_domain_bind_keys(
        master_key_.data(),
        profile_,
        view.header.salt,
        view.header.nonce,
        view.header.flags,
        0ULL,
        aad,
        aad_len,
        rounds,
        enc_key,
        mac_key
    );

    quentra_tag_chain_t chain{};
    build_tag_chain(&chain, mac_key, packet, nullptr, 0u, aad, aad_len, view.ciphertext, ct_len, rounds);
    const quentra_status_t verify_st = quentra_tag_chain_verify(
        &chain,
        static_cast<uint64_t>(aad_len),
        static_cast<uint64_t>(ct_len),
        0ULL,
        view.tag
    );
    if (verify_st != QUENTRA_OK) {
        state_ = EngineState::Ready;
        return verify_st;
    }

    state_ = EngineState::Decrypting;
    if (ct_len > 0u) {
        apply_keystream_raw(enc_key, view.header.salt, view.header.nonce, view.ciphertext, ct_len, out_plaintext, rounds, false);
    }

    *out_plaintext_len = ct_len;
    state_ = EngineState::Ready;
    return QUENTRA_OK;
}

StreamEngine::StreamEngine(
    quentra_profile_t profile,
    const uint8_t *master_key,
    const uint8_t *salt,
    const uint8_t *base_nonce,
    uint64_t epoch_interval,
    bool is_encrypt
) noexcept
    : profile_(profile),
      state_(StreamState::Uninitialized),
      is_encrypt_(is_encrypt),
      salt_{},
      base_nonce_{},
      enc_key_{},
      mac_key_{},
      epoch_(0ULL),
      epoch_interval_(epoch_interval == 0ULL ? QUENTRA_DEFAULT_EPOCH_INTERVAL : epoch_interval),
      chunk_index_(0ULL) {
    if (master_key != nullptr && salt != nullptr && base_nonce != nullptr && is_supported_profile(profile)) {
        std::memcpy(salt_.data(), salt, QUENTRA_SALT_LEN);
        std::memcpy(base_nonce_.data(), base_nonce, QUENTRA_NONCE_LEN);
        quentra_domain_bind_keys(
            master_key,
            profile_,
            salt_.data(),
            base_nonce_.data(),
            QUENTRA_FLAG_STREAM_CHUNK,
            0ULL,
            nullptr,
            0u,
            rounds_for_profile(profile_),
            enc_key_,
            mac_key_
        );
        state_ = StreamState::Ready;
    }
}

StreamEngine::~StreamEngine() noexcept {
    destroy();
}

StreamState StreamEngine::state() const noexcept {
    return state_;
}

uint64_t StreamEngine::epoch() const noexcept {
    return epoch_;
}

void StreamEngine::destroy() noexcept {
    quentra_secure_zero(salt_.data(), salt_.size());
    quentra_secure_zero(base_nonce_.data(), base_nonce_.size());
    quentra_secure_zero(enc_key_, sizeof(enc_key_));
    quentra_secure_zero(mac_key_, sizeof(mac_key_));
    epoch_ = 0ULL;
    chunk_index_ = 0ULL;
    state_ = StreamState::Destroyed;
}

void StreamEngine::derive_chunk_nonce(uint8_t out_nonce[QUENTRA_NONCE_LEN]) const noexcept {
    std::memcpy(out_nonce, base_nonce_.data(), QUENTRA_NONCE_LEN);
    const uint64_t coeff = (chunk_index_ + 1ULL) * SILVER_RATIO_ODD;
    const uint64_t w0 = gf2_add_u64(load_le64(out_nonce), chunk_index_);
    const uint64_t w1 = gf2_add_u64(load_le64(out_nonce + 8u), epoch_ * GOLDEN_RATIO_ODD);
    const uint64_t w2 = gf2_add_u64(load_le64(out_nonce + 16u), coeff);
    store_le64(out_nonce, w0);
    store_le64(out_nonce + 8u, w1);
    store_le64(out_nonce + 16u, w2);
}

void StreamEngine::ratchet_epoch() noexcept {
    quentra_domain_bind_epoch(
        profile_,
        salt_.data(),
        base_nonce_.data(),
        epoch_,
        chunk_index_,
        rounds_for_profile(profile_),
        enc_key_,
        mac_key_
    );
    ++epoch_;
}

quentra_status_t StreamEngine::push_chunk(
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    bool is_final,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    if (state_ == StreamState::Finalized) {
        return QUENTRA_ERR_STREAM_FINALIZED;
    }
    if (!is_encrypt_ || (state_ != StreamState::Ready && state_ != StreamState::Active)) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (out_packet == nullptr || out_packet_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > 0u && plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (plaintext_len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return QUENTRA_ERR_OVERFLOW;
    }

    const size_t required = quentra_packet_required_size(static_cast<uint64_t>(plaintext_len));
    if (required == 0u) {
        return QUENTRA_ERR_OVERFLOW;
    }
    if (out_packet_cap < required) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t chunk_nonce[QUENTRA_NONCE_LEN];
    uint8_t stream_ctx[24] = {};
    uint8_t tag[QUENTRA_TAG_LEN] = {};
    ZeroScope nonce_guard{chunk_nonce, sizeof(chunk_nonce)};
    ZeroScope ctx_guard{stream_ctx, sizeof(stream_ctx)};
    ZeroScope tag_guard{tag, sizeof(tag)};

    derive_chunk_nonce(chunk_nonce);
    store_le64(stream_ctx, epoch_);
    store_le64(stream_ctx + 8u, chunk_index_);
    stream_ctx[16] = is_final ? 1u : 0u;

    quentra_header_t hdr{};
    hdr.magic[0] = QUENTRA_MAGIC_0;
    hdr.magic[1] = QUENTRA_MAGIC_1;
    hdr.magic[2] = QUENTRA_MAGIC_2;
    hdr.magic[3] = QUENTRA_MAGIC_3;
    hdr.version = QUENTRA_PROTOCOL_VERSION;
    hdr.profile = static_cast<uint8_t>(profile_);
    hdr.flags = QUENTRA_FLAG_STREAM_CHUNK |
                (is_final ? QUENTRA_FLAG_STREAM_FINAL : 0u) |
                (aad_len > 0u ? QUENTRA_FLAG_HAS_AAD : 0u);
    std::memcpy(hdr.salt, salt_.data(), QUENTRA_SALT_LEN);
    std::memcpy(hdr.nonce, chunk_nonce, QUENTRA_NONCE_LEN);
    hdr.ciphertext_len = static_cast<uint64_t>(plaintext_len);

    std::vector<uint8_t> ct(plaintext_len);
    ZeroScope ct_guard{ct.empty() ? nullptr : ct.data(), ct.size()};

    const uint32_t rounds = rounds_for_profile(profile_);
    if (plaintext_len > 0u) {
        apply_keystream_raw(enc_key_, salt_.data(), chunk_nonce, plaintext, plaintext_len, ct.data(), rounds, true);
    }

    size_t written = 0u;
    const quentra_status_t st = quentra_envelope_encode(
        &hdr,
        ct.empty() ? nullptr : ct.data(),
        tag,
        out_packet,
        out_packet_cap,
        &written
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    quentra_tag_chain_t chain{};
    build_tag_chain(
        &chain,
        mac_key_,
        out_packet,
        stream_ctx,
        sizeof(stream_ctx),
        aad,
        aad_len,
        ct.empty() ? nullptr : ct.data(),
        ct.size(),
        rounds
    );
    quentra_tag_chain_finalize(
        &chain,
        static_cast<uint64_t>(aad_len),
        static_cast<uint64_t>(ct.size()),
        static_cast<uint64_t>(sizeof(stream_ctx)),
        tag
    );

    std::memcpy(out_packet + QUENTRA_HEADER_LEN + plaintext_len, tag, QUENTRA_TAG_LEN);
    *out_packet_len = written;

    ++chunk_index_;
    state_ = is_final ? StreamState::Finalized : StreamState::Active;

    if (!is_final && (chunk_index_ % epoch_interval_) == 0ULL) {
        ratchet_epoch();
    }

    return QUENTRA_OK;
}

quentra_status_t StreamEngine::pull_chunk(
    const uint8_t *packet,
    size_t packet_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int *out_is_final
) noexcept {
    if (state_ == StreamState::Finalized) {
        return QUENTRA_ERR_STREAM_FINALIZED;
    }
    if (is_encrypt_ || (state_ != StreamState::Ready && state_ != StreamState::Active)) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (packet == nullptr || out_plaintext_len == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && aad == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    quentra_packet_view_t view{};
    const quentra_status_t decode_st = quentra_envelope_decode(packet, packet_len, &view);
    if (decode_st != QUENTRA_OK) {
        return decode_st;
    }
    if (view.header.profile != static_cast<uint8_t>(profile_)) {
        return QUENTRA_ERR_UNSUPPORTED_PROF;
    }
    if ((view.header.flags & QUENTRA_FLAG_STREAM_CHUNK) == 0u) {
        return QUENTRA_ERR_INVALID_FLAGS;
    }

    const bool has_aad_flag = (view.header.flags & QUENTRA_FLAG_HAS_AAD) != 0u;
    if (has_aad_flag != (aad_len > 0u)) {
        return QUENTRA_ERR_AUTH_FAILED;
    }
    if (quentra_ct_memcmp(view.header.salt, salt_.data(), QUENTRA_SALT_LEN) != 0) {
        return QUENTRA_ERR_AUTH_FAILED;
    }

    uint8_t expected_nonce[QUENTRA_NONCE_LEN];
    ZeroScope nonce_guard{expected_nonce, sizeof(expected_nonce)};
    derive_chunk_nonce(expected_nonce);
    if (quentra_ct_memcmp(view.header.nonce, expected_nonce, QUENTRA_NONCE_LEN) != 0) {
        return QUENTRA_ERR_STREAM_SEQUENCE;
    }

    const size_t ct_len = static_cast<size_t>(view.header.ciphertext_len);
    if (ct_len > 0u && out_plaintext == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (out_plaintext_cap < ct_len) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    const bool packet_is_final = (view.header.flags & QUENTRA_FLAG_STREAM_FINAL) != 0u;
    uint8_t stream_ctx[24] = {};
    ZeroScope ctx_guard{stream_ctx, sizeof(stream_ctx)};

    store_le64(stream_ctx, epoch_);
    store_le64(stream_ctx + 8u, chunk_index_);
    stream_ctx[16] = packet_is_final ? 1u : 0u;

    const uint32_t rounds = rounds_for_profile(profile_);
    quentra_tag_chain_t chain{};
    build_tag_chain(&chain, mac_key_, packet, stream_ctx, sizeof(stream_ctx), aad, aad_len, view.ciphertext, ct_len, rounds);
    const quentra_status_t verify_st = quentra_tag_chain_verify(
        &chain,
        static_cast<uint64_t>(aad_len),
        static_cast<uint64_t>(ct_len),
        static_cast<uint64_t>(sizeof(stream_ctx)),
        view.tag
    );
    if (verify_st != QUENTRA_OK) {
        return verify_st;
    }

    if (ct_len > 0u) {
        apply_keystream_raw(enc_key_, salt_.data(), expected_nonce, view.ciphertext, ct_len, out_plaintext, rounds, false);
    }

    *out_plaintext_len = ct_len;
    if (out_is_final != nullptr) {
        *out_is_final = packet_is_final ? 1 : 0;
    }

    ++chunk_index_;
    state_ = packet_is_final ? StreamState::Finalized : StreamState::Active;

    if (!packet_is_final && (chunk_index_ % epoch_interval_) == 0ULL) {
        ratchet_epoch();
    }

    return QUENTRA_OK;
}

quentra_status_t StreamEngine::finish() const noexcept {
    if (state_ == StreamState::Destroyed || state_ == StreamState::Uninitialized) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    if (state_ != StreamState::Finalized) {
        return QUENTRA_ERR_STREAM_TRUNCATED;
    }
    return QUENTRA_OK;
}

}

struct quentra_ctx_s {
    quentra::Engine engine;

    quentra_ctx_s(quentra_profile_t profile, const uint8_t *master_key) noexcept
        : engine(profile, master_key) {}
};

struct quentra_stream_s {
    quentra::StreamEngine stream;

    quentra_stream_s(
        quentra_profile_t profile,
        const uint8_t *master_key,
        const uint8_t *salt,
        const uint8_t *base_nonce,
        uint64_t epoch_interval,
        bool is_encrypt
    ) noexcept
        : stream(profile, master_key, salt, base_nonce, epoch_interval, is_encrypt) {}
};

extern "C" {

quentra_status_t quentra_ctx_create(
    quentra_profile_t profile,
    const uint8_t *master_key,
    size_t master_key_len,
    quentra_ctx_t **out_ctx
) {
    if (master_key == nullptr || out_ctx == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (master_key_len != QUENTRA_MASTER_KEY_LEN) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (profile != QUENTRA_PROFILE_HYBRID_EXPERIMENTAL &&
        profile != QUENTRA_PROFILE_PQ_STANDARD &&
        profile != QUENTRA_PROFILE_WASM_LIGHT) {
        return QUENTRA_ERR_UNSUPPORTED_PROF;
    }

    quentra_ctx_t *ctx = new (std::nothrow) quentra_ctx_s(profile, master_key);
    if (ctx == nullptr) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (ctx->engine.state() != quentra::EngineState::Ready) {
        delete ctx;
        return QUENTRA_ERR_STATE_INVALID;
    }

    *out_ctx = ctx;
    return QUENTRA_OK;
}

quentra_status_t quentra_ctx_seal(
    quentra_ctx_t *ctx,
    const uint8_t *salt,
    const uint8_t *nonce,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    if (ctx == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return ctx->engine.seal(
            salt,
            nonce,
            aad,
            aad_len,
            plaintext,
            plaintext_len,
            out_packet,
            out_packet_cap,
            out_packet_len
        );
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t quentra_ctx_open(
    quentra_ctx_t *ctx,
    const uint8_t *packet,
    size_t packet_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) {
    if (ctx == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return ctx->engine.open(
        packet,
        packet_len,
        aad,
        aad_len,
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len
    );
}

void quentra_ctx_destroy(quentra_ctx_t *ctx) {
    if (ctx == nullptr) {
        return;
    }
    ctx->engine.destroy();
    delete ctx;
}

quentra_status_t quentra_stream_create(
    quentra_ctx_t *ctx,
    const uint8_t *salt,
    const uint8_t *base_nonce,
    uint64_t epoch_interval,
    int is_encrypt,
    quentra_stream_t **out_stream
) {
    if (ctx == nullptr || salt == nullptr || base_nonce == nullptr || out_stream == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (ctx->engine.state() != quentra::EngineState::Ready) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    if (is_encrypt != 0) {
        try {
            const quentra_status_t nonce_st = ctx->engine.register_nonce(base_nonce);
            if (nonce_st != QUENTRA_OK) {
                return nonce_st;
            }
        } catch (...) {
            return QUENTRA_ERR_INTERNAL;
        }
    }

    quentra_stream_t *s = new (std::nothrow) quentra_stream_s(
        ctx->engine.profile(),
        ctx->engine.master_key_data(),
        salt,
        base_nonce,
        epoch_interval,
        is_encrypt != 0
    );
    if (s == nullptr) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (s->stream.state() != quentra::StreamState::Ready) {
        delete s;
        return QUENTRA_ERR_STATE_INVALID;
    }

    *out_stream = s;
    return QUENTRA_OK;
}

quentra_status_t quentra_stream_push_chunk(
    quentra_stream_t *stream,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    int is_final,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    if (stream == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        return stream->stream.push_chunk(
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

quentra_status_t quentra_stream_pull_chunk(
    quentra_stream_t *stream,
    const uint8_t *packet,
    size_t packet_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int *out_is_final
) {
    if (stream == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return stream->stream.pull_chunk(
        packet,
        packet_len,
        aad,
        aad_len,
        out_plaintext,
        out_plaintext_cap,
        out_plaintext_len,
        out_is_final
    );
}

quentra_status_t quentra_stream_finish(quentra_stream_t *stream) {
    if (stream == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return stream->stream.finish();
}

quentra_status_t quentra_stream_epoch(
    const quentra_stream_t *stream,
    uint64_t *out_epoch
) {
    if (stream == nullptr || out_epoch == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    *out_epoch = stream->stream.epoch();
    return QUENTRA_OK;
}

void quentra_stream_destroy(quentra_stream_t *stream) {
    if (stream == nullptr) {
        return;
    }
    stream->stream.destroy();
    delete stream;
}

}
