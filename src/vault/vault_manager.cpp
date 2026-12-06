#include "vault_manager.hpp"

#include <chrono>
#include <cstring>
#include <vector>

namespace quentra_mgr {

namespace {

constexpr wchar_t MASTER_VAULT_FILE[] = L"vault_master.qtr1";
constexpr uint8_t MASTER_DOMAIN[]     = {'Q', 'T', 'R', '-', 'M', 'G', 'R', '-', 'M', 'A', 'S', 'T', 'E', 'R'};
constexpr uint8_t RECORD_HEADER_TAG[] = {'Q', 'M', 'R', '1'};
constexpr uint64_t SILVER_ODD_MGR     = 0x6A09E667F3BCC909ULL;
constexpr uint64_t GOLDEN_ODD_MGR     = 0x9E3779B97F4A7C15ULL;

struct VaultZeroGuard {
    void *ptr;
    size_t len;
    ~VaultZeroGuard() noexcept {
        if (ptr != nullptr && len > 0u) {
            quentra_secure_zero(ptr, len);
        }
    }
};

uint64_t gf2_add_u64(uint64_t a, uint64_t b) noexcept {
    return (a | b) - (a & b);
}

void store_le32(uint8_t *dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

uint32_t load_le32(const uint8_t *src) noexcept {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

void store_le64(uint8_t *dst, uint64_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    dst[4] = static_cast<uint8_t>((v >> 32) & 0xFFu);
    dst[5] = static_cast<uint8_t>((v >> 40) & 0xFFu);
    dst[6] = static_cast<uint8_t>((v >> 48) & 0xFFu);
    dst[7] = static_cast<uint8_t>((v >> 56) & 0xFFu);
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

void append_u32(std::vector<uint8_t> &buf, uint32_t v) {
    uint8_t tmp[4];
    store_le32(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 4u);
}

void append_u64(std::vector<uint8_t> &buf, uint64_t v) {
    uint8_t tmp[8];
    store_le64(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 8u);
}

void append_blob(std::vector<uint8_t> &buf, const uint8_t *data, size_t len) {
    append_u32(buf, static_cast<uint32_t>(len));
    if (len > 0u && data != nullptr) {
        buf.insert(buf.end(), data, data + len);
    }
}

bool read_u32_cursor(const std::vector<uint8_t> &buf, size_t &off, uint32_t &out) noexcept {
    if (off + 4u > buf.size()) {
        return false;
    }
    out = load_le32(buf.data() + off);
    off += 4u;
    return true;
}

bool read_u64_cursor(const std::vector<uint8_t> &buf, size_t &off, uint64_t &out) noexcept {
    if (off + 8u > buf.size()) {
        return false;
    }
    out = load_le64(buf.data() + off);
    off += 8u;
    return true;
}

bool read_blob_cursor(const std::vector<uint8_t> &buf, size_t &off, std::vector<uint8_t> &out) {
    uint32_t len = 0u;
    if (!read_u32_cursor(buf, off, len)) {
        return false;
    }
    if (static_cast<size_t>(len) > buf.size() - off) {
        return false;
    }
    out.assign(buf.begin() + static_cast<ptrdiff_t>(off),
               buf.begin() + static_cast<ptrdiff_t>(off + len));
    off += len;
    return true;
}

bool read_str_cursor(const std::vector<uint8_t> &buf, size_t &off, std::string &out) {
    uint32_t len = 0u;
    if (!read_u32_cursor(buf, off, len)) {
        return false;
    }
    if (static_cast<size_t>(len) > buf.size() - off) {
        return false;
    }
    out.assign(reinterpret_cast<const char *>(buf.data() + off), len);
    off += len;
    return true;
}

std::string bytes_to_hex(const uint8_t *data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2u);
    for (size_t i = 0u; i < len; ++i) {
        s.push_back(hex[(data[i] >> 4) & 0x0Fu]);
        s.push_back(hex[data[i] & 0x0Fu]);
    }
    return s;
}

std::wstring utf8_to_wide_ascii_id(const std::string &id) {
    std::wstring w = L"entry_";
    for (char c : id) {
        w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    }
    w += L".qtr1";
    return w;
}

uint64_t fold_domain_u64(const std::string &a, const std::string &b, const std::string &c) noexcept {
    uint64_t h = 0x5154524D47524431ULL;
    auto fold = [&h](const std::string &s, uint64_t sep) {
        h = gf2_add_u64(h, sep);
        for (size_t i = 0u; i < s.size(); ++i) {
            const uint64_t ch = static_cast<uint64_t>(static_cast<unsigned char>(s[i])) + 1ULL;
            h = gf2_add_u64((h << 9) | (h >> 55), ch * GOLDEN_ODD_MGR);
            h = (h + static_cast<uint64_t>(i)) * SILVER_ODD_MGR;
        }
    };
    fold(a, 0x51545231ULL);
    fold(b, 0x51545232ULL);
    fold(c, 0x51545233ULL);
    return h;
}

std::string build_inner_aad(const std::string &id, const std::string &site, const std::string &username) {
    return std::string("QTR-PWD-INNER|") + id + "|" + site + "|" + username;
}

}

VaultManager::VaultManager() noexcept
    : sandbox_(),
      wasm_(),
      defense_(nullptr),
      mesh_(nullptr),
      master_key_{},
      vault_salt_{},
      platform_tag_(0ULL),
      unlocked_(false),
      keys_locked_in_ram_(false),
      views_(),
      cache_() {}

VaultManager::~VaultManager() noexcept {
    lock_vault();
    wasm_.destroy();
    if (defense_ != nullptr) {
        quentra_defense_destroy(defense_);
        defense_ = nullptr;
    }
    if (keys_locked_in_ram_) {
        WinSandbox::unlock_memory(master_key_, sizeof(master_key_));
        WinSandbox::unlock_memory(vault_salt_, sizeof(vault_salt_));
        keys_locked_in_ram_ = false;
    }
}

uint64_t VaultManager::current_time_ms() noexcept {
    const auto now = std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()
    );
    return static_cast<uint64_t>(now.time_since_epoch().count());
}

uint64_t VaultManager::compute_platform_tag() const noexcept {
    DWORD serial = 0u;
    (void)GetVolumeInformationW(L"C:\\", nullptr, 0u, &serial, nullptr, nullptr, nullptr, 0u);
    wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD clen = MAX_COMPUTERNAME_LENGTH + 1u;
    (void)GetComputerNameW(comp, &clen);
    uint64_t tag = (static_cast<uint64_t>(serial) * SILVER_ODD_MGR) + 0x57494E3634515452ULL;
    for (DWORD i = 0u; i < clen; ++i) {
        tag = gf2_add_u64((tag << 7) | (tag >> 57), static_cast<uint64_t>(comp[i]) * GOLDEN_ODD_MGR);
    }
    return tag;
}

quentra_status_t VaultManager::startup(const std::wstring &vault_dir_override) noexcept {
    const quentra_status_t sbx = sandbox_.activate(vault_dir_override);
    if (sbx != QUENTRA_OK) {
        return sbx;
    }

    const quentra_status_t wst = wasm_.init();
    if (wst != QUENTRA_OK) {
        return wst;
    }

    if (defense_ == nullptr) {
        quentra_vault_profile_spec_t spec{};
        (void)quentra_vault_get_spec(QUENTRA_TARGET_PASSWORD_VAULT, &spec);
        const quentra_status_t dst = quentra_defense_create(spec.defense_lock_threshold, &defense_);
        if (dst != QUENTRA_OK) {
            return dst;
        }
    }

    if (!keys_locked_in_ram_) {
        const bool l1 = WinSandbox::lock_memory(master_key_, sizeof(master_key_));
        const bool l2 = WinSandbox::lock_memory(vault_salt_, sizeof(vault_salt_));
        keys_locked_in_ram_ = l1 && l2;
    }

    platform_tag_ = compute_platform_tag();
    check_tamper_and_record();
    return QUENTRA_OK;
}

void VaultManager::bind_window(HWND hwnd) noexcept {
    sandbox_.protect_window(hwnd);
}

bool VaultManager::vault_exists() const noexcept {
    std::wstring path;
    if (sandbox_.resolve_jailed_path(MASTER_VAULT_FILE, path) != QUENTRA_OK) {
        return false;
    }
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0u;
}

bool VaultManager::is_unlocked() const noexcept {
    return unlocked_;
}

bool VaultManager::is_defense_locked() const noexcept {
    if (defense_ == nullptr) {
        return false;
    }
    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    (void)quentra_defense_status(defense_, &lvl, nullptr);
    return lvl == QUENTRA_DEFENSE_LOCKED;
}

void VaultManager::check_tamper_and_record() noexcept {
    if (defense_ != nullptr && sandbox_.refresh_tamper_state()) {
        (void)quentra_defense_record_event(defense_, QUENTRA_ERR_ORBITAL_EXPIRED, 0ULL, nullptr, nullptr);
    }
}

void VaultManager::wipe_session_keys() noexcept {
    quentra_secure_zero(master_key_, sizeof(master_key_));
    quentra_secure_zero(vault_salt_, sizeof(vault_salt_));
    if (mesh_ != nullptr) {
        quentra_unified_mesh_destroy(mesh_);
        mesh_ = nullptr;
    }
    wasm_.wipe_memory();
    for (auto &c : cache_) {
        quentra_secure_zero(c.sealed_inner_password.data(), c.sealed_inner_password.size());
        quentra_secure_zero(c.sealed_explanation.data(), c.sealed_explanation.size());
    }
    cache_.clear();
    views_.clear();
    unlocked_ = false;
}

quentra_status_t VaultManager::initialize_vault(const std::string &master_passphrase) noexcept {
    if (master_passphrase.empty() || is_defense_locked()) {
        return is_defense_locked() ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_INVALID_ARG;
    }
    if (vault_exists()) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    lock_vault();

    quentra_vault_profile_spec_t spec{};
    (void)quentra_vault_get_spec(QUENTRA_TARGET_PASSWORD_VAULT, &spec);

    uint8_t new_salt[QUENTRA_SALT_LEN];
    uint8_t derived_master[QUENTRA_MASTER_KEY_LEN];
    VaultZeroGuard salt_guard{new_salt, sizeof(new_salt)};
    VaultZeroGuard key_guard{derived_master, sizeof(derived_master)};

    quentra_status_t st = quentra_csprng_bytes(new_salt, sizeof(new_salt));
    if (st != QUENTRA_OK) {
        return st;
    }

    st = quentra_keygen_derive_from_secret(
        reinterpret_cast<const uint8_t *>(master_passphrase.data()),
        master_passphrase.size(),
        new_salt,
        MASTER_DOMAIN,
        sizeof(MASTER_DOMAIN),
        spec.kdf_iterations,
        derived_master
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    uint8_t header_payload[48] = {};
    VaultZeroGuard hp_guard{header_payload, sizeof(header_payload)};
    const uint8_t canary[8] = {'Q', 'T', 'R', 'M', 'G', 'R', 'V', '1'};
    std::memcpy(header_payload, canary, sizeof(canary));
    std::memcpy(header_payload + 8u, new_salt, QUENTRA_SALT_LEN);
    store_le64(header_payload + 40u, platform_tag_);

    std::vector<uint8_t> packet(quentra_packet_required_size(sizeof(header_payload)) + 64u);
    size_t packet_len = 0u;
    st = quentra_vault_seal_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        reinterpret_cast<const uint8_t *>(master_passphrase.data()),
        master_passphrase.size(),
        MASTER_DOMAIN,
        sizeof(MASTER_DOMAIN),
        header_payload,
        sizeof(header_payload),
        packet.data(),
        packet.size(),
        &packet_len
    );
    if (st != QUENTRA_OK) {
        return st;
    }
    packet.resize(packet_len);

    st = sandbox_.write_vault_packet(MASTER_VAULT_FILE, packet);
    if (st != QUENTRA_OK) {
        return st;
    }

    std::memcpy(vault_salt_, new_salt, QUENTRA_SALT_LEN);
    std::memcpy(master_key_, derived_master, QUENTRA_MASTER_KEY_LEN);

    st = quentra_unified_mesh_create(
        spec.crypto_profile,
        master_key_,
        QUENTRA_MASTER_KEY_LEN,
        vault_salt_,
        0x5154524D47525331ULL,
        101ULL,
        202ULL,
        platform_tag_,
        quentra_detect_os_class(),
        QUENTRA_WIDE_CHUNK_64K,
        spec.epoch_interval,
        QUENTRA_ORBITAL_DEFAULT_TTL_MS,
        spec.defense_lock_threshold,
        &mesh_
    );
    if (st != QUENTRA_OK) {
        wipe_session_keys();
        return st;
    }

    unlocked_ = true;
    return refresh_entries_locked();
}

quentra_status_t VaultManager::unlock_vault(const std::string &master_passphrase) noexcept {
    if (master_passphrase.empty()) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (is_defense_locked()) {
        wipe_session_keys();
        return QUENTRA_ERR_DEFENSE_LOCKED;
    }

    check_tamper_and_record();

    std::vector<uint8_t> packet;
    quentra_status_t st = sandbox_.read_vault_packet(MASTER_VAULT_FILE, packet);
    if (st != QUENTRA_OK) {
        return st;
    }

    quentra_vault_profile_spec_t spec{};
    (void)quentra_vault_get_spec(QUENTRA_TARGET_PASSWORD_VAULT, &spec);

    const uint64_t now_ms = current_time_ms();
    quentra_orbital_ctx_t orb_ctx{};
    orb_ctx.platform_tag = platform_tag_;
    orb_ctx.os_class = static_cast<uint32_t>(quentra_detect_os_class());
    orb_ctx.target = QUENTRA_TARGET_PASSWORD_VAULT;
    orb_ctx.domain_id = 0x5154524D47524F31ULL;
    orb_ctx.window_step = 0ULL;
    orb_ctx.ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;

    uint8_t header_payload[64] = {};
    VaultZeroGuard hp_guard{header_payload, sizeof(header_payload)};
    size_t payload_len = 0u;

    st = quentra_vault_open_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        reinterpret_cast<const uint8_t *>(master_passphrase.data()),
        master_passphrase.size(),
        MASTER_DOMAIN,
        sizeof(MASTER_DOMAIN),
        packet.data(),
        packet.size(),
        &orb_ctx,
        now_ms,
        now_ms,
        defense_,
        header_payload,
        sizeof(header_payload),
        &payload_len
    );
    if (st != QUENTRA_OK) {
        if (is_defense_locked()) {
            wipe_session_keys();
        }
        return st;
    }

    const uint8_t expected_canary[8] = {'Q', 'T', 'R', 'M', 'G', 'R', 'V', '1'};
    if (payload_len != 48u || quentra_ct_memcmp(header_payload, expected_canary, sizeof(expected_canary)) != 0) {
        (void)quentra_defense_record_event(defense_, QUENTRA_ERR_AUTH_FAILED, 0ULL, nullptr, nullptr);
        if (is_defense_locked()) {
            wipe_session_keys();
        }
        return QUENTRA_ERR_AUTH_FAILED;
    }

    uint8_t new_salt[QUENTRA_SALT_LEN];
    uint8_t derived_master[QUENTRA_MASTER_KEY_LEN];
    VaultZeroGuard salt_guard{new_salt, sizeof(new_salt)};
    VaultZeroGuard key_guard{derived_master, sizeof(derived_master)};
    std::memcpy(new_salt, header_payload + 8u, QUENTRA_SALT_LEN);

    st = quentra_keygen_derive_from_secret(
        reinterpret_cast<const uint8_t *>(master_passphrase.data()),
        master_passphrase.size(),
        new_salt,
        MASTER_DOMAIN,
        sizeof(MASTER_DOMAIN),
        spec.kdf_iterations,
        derived_master
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    lock_vault();
    std::memcpy(vault_salt_, new_salt, QUENTRA_SALT_LEN);
    std::memcpy(master_key_, derived_master, QUENTRA_MASTER_KEY_LEN);

    st = quentra_unified_mesh_create(
        spec.crypto_profile,
        master_key_,
        QUENTRA_MASTER_KEY_LEN,
        vault_salt_,
        0x5154524D47525331ULL,
        101ULL,
        202ULL,
        platform_tag_,
        quentra_detect_os_class(),
        QUENTRA_WIDE_CHUNK_64K,
        spec.epoch_interval,
        QUENTRA_ORBITAL_DEFAULT_TTL_MS,
        spec.defense_lock_threshold,
        &mesh_
    );
    if (st != QUENTRA_OK) {
        wipe_session_keys();
        return st;
    }

    unlocked_ = true;
    return refresh_entries_locked();
}

void VaultManager::lock_vault() noexcept {
    wipe_session_keys();
}

quentra_status_t VaultManager::derive_entry_mesh_aad(
    const std::string &id,
    const uint8_t entry_salt[QUENTRA_SALT_LEN],
    uint8_t out_aad_prefix[64]
) const noexcept {
    uint64_t wide_state[QUENTRA_WIDE_STATE_WORDS] = {};
    uint64_t rk_lo[QUENTRA_BLOCK_WORDS] = {};
    uint64_t rk_hi[QUENTRA_BLOCK_WORDS] = {};
    VaultZeroGuard ws_guard{wide_state, sizeof(wide_state)};
    VaultZeroGuard rlo_guard{rk_lo, sizeof(rk_lo)};
    VaultZeroGuard rhi_guard{rk_hi, sizeof(rk_hi)};

    for (size_t i = 0u; i < 4u; ++i) {
        wide_state[i] = load_le64(master_key_ + i * 8u);
        wide_state[i + 4u] = load_le64(entry_salt + i * 8u);
        wide_state[i + 8u] = load_le64(vault_salt_ + i * 8u);
        wide_state[i + 12u] = gf2_add_u64(wide_state[i], wide_state[i + 8u]);
        rk_lo[i] = wide_state[i];
        rk_lo[i + 4u] = wide_state[i + 4u];
        rk_hi[i] = wide_state[i + 8u];
        rk_hi[i + 4u] = wide_state[i + 12u];
    }

    const uint64_t id_lane = fold_domain_u64(id, "ENTRY-MESH", "WIN64");
    uint64_t *lo = wide_state;
    uint64_t *hi = wide_state + QUENTRA_BLOCK_WORDS;

    quentra_lane_weave_round(lo, id_lane, platform_tag_);
    quentra_asm_diffuse_mix(lo, hi);
    quentra_asm_permute_block(lo, rk_lo, 16u);
    quentra_lane_unweave_fold(hi, lo);
    quentra_asm_diffuse_mix(hi, rk_hi);
    quentra_asm_permute_block(hi, rk_hi, 16u);

    for (size_t i = 0u; i < 4u; ++i) {
        store_le64(out_aad_prefix + i * 8u, wide_state[i]);
        store_le64(out_aad_prefix + 32u + i * 8u, wide_state[i + 8u]);
    }
    return QUENTRA_OK;
}

quentra_status_t VaultManager::derive_entry_base_nonce(
    const std::string &id,
    const uint8_t entry_salt[QUENTRA_SALT_LEN],
    uint8_t out_nonce[QUENTRA_NONCE_LEN]
) const noexcept {
    const std::string dom = std::string("ENTRY-NONCE|") + id;
    uint8_t derived[QUENTRA_MASTER_KEY_LEN] = {};
    VaultZeroGuard d_guard{derived, sizeof(derived)};
    const quentra_status_t st = quentra_keygen_derive_from_secret(
        master_key_,
        QUENTRA_MASTER_KEY_LEN,
        entry_salt,
        reinterpret_cast<const uint8_t *>(dom.data()),
        dom.size(),
        8u,
        derived
    );
    if (st != QUENTRA_OK) {
        return st;
    }
    std::memcpy(out_nonce, derived, QUENTRA_NONCE_LEN);
    return QUENTRA_OK;
}

quentra_status_t VaultManager::derive_wasm_key(
    const std::string &id,
    const std::string &site,
    const std::string &username,
    uint8_t out_key_64b[QUENTRA_WIDE_KEY_LEN]
) const noexcept {
    const std::string d1 = std::string("WASM-LO|") + id + "|" + site + "|" + username;
    const std::string d2 = std::string("WASM-HI|") + id + "|" + site + "|" + username;

    quentra_status_t st = quentra_keygen_derive_from_secret(
        master_key_,
        QUENTRA_MASTER_KEY_LEN,
        vault_salt_,
        reinterpret_cast<const uint8_t *>(d1.data()),
        d1.size(),
        16u,
        out_key_64b
    );
    if (st != QUENTRA_OK) {
        return st;
    }
    return quentra_keygen_derive_from_secret(
        master_key_,
        QUENTRA_MASTER_KEY_LEN,
        vault_salt_,
        reinterpret_cast<const uint8_t *>(d2.data()),
        d2.size(),
        16u,
        out_key_64b + QUENTRA_MASTER_KEY_LEN
    );
}

quentra_status_t VaultManager::add_entry(
    const std::string &site,
    const std::string &username,
    const std::string &password,
    const std::string &explanation,
    std::string *out_id
) noexcept {
    if (!unlocked_ || is_defense_locked()) {
        return is_defense_locked() ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    if (site.empty() || username.empty() || password.empty()) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (password.size() > 30000u || explanation.size() > 30000u || site.size() > 1024u || username.size() > 1024u) {
        return QUENTRA_ERR_OVERFLOW;
    }

    try {
        uint8_t id_bytes[8] = {};
        quentra_status_t st = quentra_csprng_bytes(id_bytes, sizeof(id_bytes));
        if (st != QUENTRA_OK) {
            return st;
        }
        const std::string id = bytes_to_hex(id_bytes, sizeof(id_bytes));
        const uint64_t created_ms = current_time_ms();

        uint8_t wasm_key[QUENTRA_WIDE_KEY_LEN] = {};
        VaultZeroGuard wk_guard{wasm_key, sizeof(wasm_key)};
        st = derive_wasm_key(id, site, username, wasm_key);
        if (st != QUENTRA_OK) {
            return st;
        }

        const uint64_t dom_tag = fold_domain_u64(id, site, username);
        std::vector<uint8_t> wasm_ct;
        uint8_t wasm_tag[QUENTRA_TAG_LEN] = {};
        st = wasm_.seal_isolated(
            wasm_key,
            dom_tag,
            reinterpret_cast<const uint8_t *>(password.data()),
            password.size(),
            wasm_ct,
            wasm_tag
        );
        if (st != QUENTRA_OK) {
            return st;
        }

        std::vector<uint8_t> inner_plain(wasm_ct.size() + QUENTRA_TAG_LEN);
        VaultZeroGuard ip_guard{inner_plain.data(), inner_plain.size()};
        if (!wasm_ct.empty()) {
            std::memcpy(inner_plain.data(), wasm_ct.data(), wasm_ct.size());
        }
        std::memcpy(inner_plain.data() + wasm_ct.size(), wasm_tag, QUENTRA_TAG_LEN);

        uint8_t inner_salt[QUENTRA_SALT_LEN] = {};
        uint8_t inner_nonce[QUENTRA_NONCE_LEN] = {};
        VaultZeroGuard is_guard{inner_salt, sizeof(inner_salt)};
        VaultZeroGuard in_guard{inner_nonce, sizeof(inner_nonce)};
        if (quentra_csprng_bytes(inner_salt, sizeof(inner_salt)) != QUENTRA_OK ||
            quentra_csprng_bytes(inner_nonce, sizeof(inner_nonce)) != QUENTRA_OK) {
            return QUENTRA_ERR_RNG_FAILED;
        }

        quentra_ctx_t *inner_ctx = nullptr;
        st = quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, master_key_, QUENTRA_MASTER_KEY_LEN, &inner_ctx);
        if (st != QUENTRA_OK) {
            return st;
        }

        const std::string inner_aad = build_inner_aad(id, site, username);
        std::vector<uint8_t> inner_packet(quentra_packet_required_size(inner_plain.size()) + 16u);
        size_t inner_pkt_len = 0u;
        st = quentra_ctx_seal(
            inner_ctx,
            inner_salt,
            inner_nonce,
            reinterpret_cast<const uint8_t *>(inner_aad.data()),
            inner_aad.size(),
            inner_plain.data(),
            inner_plain.size(),
            inner_packet.data(),
            inner_packet.size(),
            &inner_pkt_len
        );
        quentra_ctx_destroy(inner_ctx);
        if (st != QUENTRA_OK) {
            return st;
        }
        inner_packet.resize(inner_pkt_len);

        std::vector<uint8_t> exp_sealed;
        if (!explanation.empty()) {
            std::vector<uint8_t> exp_ct;
            uint8_t exp_tag[QUENTRA_TAG_LEN] = {};
            st = wasm_.seal_isolated(
                wasm_key,
                gf2_add_u64(dom_tag, 0x4558504C41494E31ULL),
                reinterpret_cast<const uint8_t *>(explanation.data()),
                explanation.size(),
                exp_ct,
                exp_tag
            );
            if (st != QUENTRA_OK) {
                return st;
            }
            exp_sealed.resize(exp_ct.size() + QUENTRA_TAG_LEN);
            if (!exp_ct.empty()) {
                std::memcpy(exp_sealed.data(), exp_ct.data(), exp_ct.size());
            }
            std::memcpy(exp_sealed.data() + exp_ct.size(), exp_tag, QUENTRA_TAG_LEN);
        }

        std::vector<uint8_t> record_blob;
        record_blob.insert(record_blob.end(), RECORD_HEADER_TAG, RECORD_HEADER_TAG + 4u);
        append_u64(record_blob, created_ms);
        append_blob(record_blob, reinterpret_cast<const uint8_t *>(id.data()), id.size());
        append_blob(record_blob, reinterpret_cast<const uint8_t *>(site.data()), site.size());
        append_blob(record_blob, reinterpret_cast<const uint8_t *>(username.data()), username.size());
        append_blob(record_blob, inner_packet.data(), inner_packet.size());
        append_blob(record_blob, exp_sealed.data(), exp_sealed.size());

        uint8_t entry_salt[QUENTRA_SALT_LEN] = {};
        uint8_t entry_nonce[QUENTRA_NONCE_LEN] = {};
        VaultZeroGuard es_guard{entry_salt, sizeof(entry_salt)};
        VaultZeroGuard en_guard{entry_nonce, sizeof(entry_nonce)};
        if (quentra_csprng_bytes(entry_salt, sizeof(entry_salt)) != QUENTRA_OK) {
            return QUENTRA_ERR_RNG_FAILED;
        }
        st = derive_entry_base_nonce(id, entry_salt, entry_nonce);
        if (st != QUENTRA_OK) {
            return st;
        }

        uint8_t mesh_aad[64] = {};
        VaultZeroGuard ma_guard{mesh_aad, sizeof(mesh_aad)};
        (void)derive_entry_mesh_aad(id, entry_salt, mesh_aad);

        quentra_ctx_t *outer_ctx = nullptr;
        st = quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, master_key_, QUENTRA_MASTER_KEY_LEN, &outer_ctx);
        if (st != QUENTRA_OK) {
            return st;
        }

        quentra_stream_t *stream_enc = nullptr;
        st = quentra_stream_create(outer_ctx, entry_salt, entry_nonce, 16ULL, 1, &stream_enc);
        if (st != QUENTRA_OK) {
            quentra_ctx_destroy(outer_ctx);
            return st;
        }

        std::vector<uint8_t> outer_packet(quentra_packet_required_size(record_blob.size()) + 16u);
        size_t outer_len = 0u;
        st = quentra_stream_push_chunk(
            stream_enc,
            mesh_aad,
            sizeof(mesh_aad),
            record_blob.data(),
            record_blob.size(),
            1,
            outer_packet.data(),
            outer_packet.size(),
            &outer_len
        );
        quentra_stream_destroy(stream_enc);
        quentra_ctx_destroy(outer_ctx);
        quentra_secure_zero(record_blob.data(), record_blob.size());
        if (st != QUENTRA_OK) {
            return st;
        }
        outer_packet.resize(outer_len);

        const std::wstring filename = utf8_to_wide_ascii_id(id);
        st = sandbox_.write_vault_packet(filename, outer_packet);
        if (st != QUENTRA_OK) {
            return st;
        }

        if (out_id != nullptr) {
            *out_id = id;
        }

        return refresh_entries_locked();
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t VaultManager::refresh_entries_locked() noexcept {
    if (!unlocked_) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    try {
        std::vector<std::wstring> files;
        quentra_status_t st = sandbox_.list_vault_packets(files);
        if (st != QUENTRA_OK) {
            return st;
        }

        views_.clear();
        cache_.clear();

        for (const std::wstring &fname : files) {
            if (fname == MASTER_VAULT_FILE) {
                continue;
            }
            if (fname.rfind(L"entry_", 0u) != 0u) {
                continue;
            }
            std::vector<uint8_t> packet;
            if (sandbox_.read_vault_packet(fname, packet) != QUENTRA_OK) {
                continue;
            }
            quentra_packet_view_t pkt_view{};
            if (quentra_envelope_decode(packet.data(), packet.size(), &pkt_view) != QUENTRA_OK) {
                if (defense_ != nullptr) {
                    (void)quentra_defense_record_event(defense_, QUENTRA_ERR_INVALID_MAGIC, 0ULL, nullptr, nullptr);
                }
                continue;
            }

            const std::wstring stem = fname.substr(6u, fname.size() - 11u);
            std::string id_hint;
            for (wchar_t ch : stem) {
                id_hint.push_back(static_cast<char>(ch));
            }

            uint8_t mesh_aad[64] = {};
            uint8_t base_nonce[QUENTRA_NONCE_LEN] = {};
            VaultZeroGuard ma_guard{mesh_aad, sizeof(mesh_aad)};
            VaultZeroGuard bn_guard{base_nonce, sizeof(base_nonce)};
            (void)derive_entry_mesh_aad(id_hint, pkt_view.header.salt, mesh_aad);
            if (derive_entry_base_nonce(id_hint, pkt_view.header.salt, base_nonce) != QUENTRA_OK) {
                continue;
            }

            quentra_ctx_t *outer_ctx = nullptr;
            if (quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, master_key_, QUENTRA_MASTER_KEY_LEN, &outer_ctx) != QUENTRA_OK) {
                continue;
            }
            quentra_stream_t *stream_dec = nullptr;
            if (quentra_stream_create(outer_ctx, pkt_view.header.salt, base_nonce, 16ULL, 0, &stream_dec) != QUENTRA_OK) {
                quentra_ctx_destroy(outer_ctx);
                continue;
            }

            std::vector<uint8_t> record_blob(static_cast<size_t>(pkt_view.header.ciphertext_len) + 16u);
            VaultZeroGuard rb_guard{record_blob.data(), record_blob.size()};
            size_t plain_len = 0u;
            int is_final = 0;
            const quentra_status_t pull_st = quentra_stream_pull_chunk(
                stream_dec,
                packet.data(),
                packet.size(),
                mesh_aad,
                sizeof(mesh_aad),
                record_blob.data(),
                record_blob.size(),
                &plain_len,
                &is_final
            );
            quentra_stream_destroy(stream_dec);
            quentra_ctx_destroy(outer_ctx);

            if (pull_st != QUENTRA_OK) {
                if (defense_ != nullptr) {
                    (void)quentra_defense_record_event(defense_, pull_st, 0ULL, nullptr, nullptr);
                }
                continue;
            }
            record_blob.resize(plain_len);
            if (record_blob.size() < 12u || std::memcmp(record_blob.data(), RECORD_HEADER_TAG, 4u) != 0) {
                continue;
            }

            size_t off = 4u;
            uint64_t created_ms = 0ULL;
            std::string rec_id;
            std::string site;
            std::string username;
            std::vector<uint8_t> inner_pwd;
            std::vector<uint8_t> exp_sealed;

            if (!read_u64_cursor(record_blob, off, created_ms) ||
                !read_str_cursor(record_blob, off, rec_id) ||
                !read_str_cursor(record_blob, off, site) ||
                !read_str_cursor(record_blob, off, username) ||
                !read_blob_cursor(record_blob, off, inner_pwd) ||
                !read_blob_cursor(record_blob, off, exp_sealed)) {
                continue;
            }

            EntryCache ec;
            ec.view.id = rec_id;
            ec.view.filename = fname;
            ec.view.site = site;
            ec.view.username = username;
            ec.view.has_explanation = !exp_sealed.empty();
            ec.view.created_ms = created_ms;
            ec.sealed_inner_password = std::move(inner_pwd);
            ec.sealed_explanation = std::move(exp_sealed);

            views_.push_back(ec.view);
            cache_.push_back(std::move(ec));
        }

        if (is_defense_locked()) {
            wipe_session_keys();
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t VaultManager::delete_entry(const std::string &id) noexcept {
    if (!unlocked_ || is_defense_locked()) {
        return is_defense_locked() ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }
    for (const auto &c : cache_) {
        if (c.view.id == id) {
            const quentra_status_t st = sandbox_.delete_vault_packet(c.view.filename);
            if (st != QUENTRA_OK) {
                return st;
            }
            return refresh_entries_locked();
        }
    }
    return QUENTRA_ERR_INVALID_ARG;
}

quentra_status_t VaultManager::reveal_entry_orbital(
    const std::string &id,
    RevealedSecret &out_secret
) noexcept {
    const uint64_t now_ms = current_time_ms();
    return reveal_entry_orbital_at(id, now_ms, now_ms, out_secret);
}

quentra_status_t VaultManager::reveal_entry_orbital_at(
    const std::string &id,
    uint64_t key_created_ms,
    uint64_t now_ms,
    RevealedSecret &out_secret
) noexcept {
    if (!unlocked_ || is_defense_locked()) {
        return is_defense_locked() ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_ERR_STATE_INVALID;
    }

    check_tamper_and_record();
    if (is_defense_locked()) {
        wipe_session_keys();
        return QUENTRA_ERR_DEFENSE_LOCKED;
    }

    const EntryCache *target = nullptr;
    for (const auto &c : cache_) {
        if (c.view.id == id) {
            target = &c;
            break;
        }
    }
    if (target == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    try {
        quentra_packet_view_t inner_view{};
        quentra_status_t st = quentra_envelope_decode(
            target->sealed_inner_password.data(),
            target->sealed_inner_password.size(),
            &inner_view
        );
        if (st != QUENTRA_OK) {
            if (defense_ != nullptr) {
                (void)quentra_defense_record_event(defense_, st, 0ULL, nullptr, nullptr);
            }
            return st;
        }

        quentra_orbital_ctx_t orb_ctx{};
        orb_ctx.platform_tag = platform_tag_;
        orb_ctx.os_class = static_cast<uint32_t>(quentra_detect_os_class());
        orb_ctx.target = QUENTRA_TARGET_PASSWORD_VAULT;
        orb_ctx.domain_id = fold_domain_u64(target->view.id, target->view.site, target->view.username);
        orb_ctx.window_step = 1ULL;
        orb_ctx.ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;

        quentra_orbital_key_t orb_preview{};
        st = quentra_orbital_derive_transient(
            master_key_,
            inner_view.header.salt,
            inner_view.header.nonce,
            &orb_ctx,
            key_created_ms,
            &orb_preview
        );
        const uint32_t planets = orb_preview.planet_count;
        const uint32_t repr_len = orb_preview.repr_len;
        quentra_orbital_wipe(&orb_preview);
        if (st != QUENTRA_OK) {
            return st;
        }

        const std::string inner_aad = build_inner_aad(target->view.id, target->view.site, target->view.username);
        std::vector<uint8_t> inner_plain(static_cast<size_t>(inner_view.header.ciphertext_len) + 16u);
        VaultZeroGuard ip_guard{inner_plain.data(), inner_plain.size()};
        size_t inner_plain_len = 0u;

        st = quentra_orbital_open_with_ttl(
            QUENTRA_PROFILE_PQ_STANDARD,
            master_key_,
            &orb_ctx,
            key_created_ms,
            now_ms,
            target->sealed_inner_password.data(),
            target->sealed_inner_password.size(),
            reinterpret_cast<const uint8_t *>(inner_aad.data()),
            inner_aad.size(),
            defense_,
            inner_plain.data(),
            inner_plain.size(),
            &inner_plain_len
        );
        if (st != QUENTRA_OK) {
            if (is_defense_locked()) {
                wipe_session_keys();
            }
            return st;
        }
        if (inner_plain_len < QUENTRA_TAG_LEN) {
            return QUENTRA_ERR_AUTH_FAILED;
        }

        const size_t ct_len = inner_plain_len - QUENTRA_TAG_LEN;
        uint8_t wasm_key[QUENTRA_WIDE_KEY_LEN] = {};
        VaultZeroGuard wk_guard{wasm_key, sizeof(wasm_key)};
        st = derive_wasm_key(target->view.id, target->view.site, target->view.username, wasm_key);
        if (st != QUENTRA_OK) {
            return st;
        }

        const uint64_t dom_tag = fold_domain_u64(target->view.id, target->view.site, target->view.username);
        std::vector<uint8_t> pwd_bytes;
        st = wasm_.open_isolated(
            wasm_key,
            dom_tag,
            inner_plain.data(),
            ct_len,
            inner_plain.data() + ct_len,
            pwd_bytes
        );
        if (st != QUENTRA_OK) {
            if (defense_ != nullptr) {
                (void)quentra_defense_record_event(defense_, st, 0ULL, nullptr, nullptr);
            }
            if (is_defense_locked()) {
                wipe_session_keys();
            }
            return st;
        }

        out_secret.password.assign(reinterpret_cast<const char *>(pwd_bytes.data()), pwd_bytes.size());
        quentra_secure_zero(pwd_bytes.data(), pwd_bytes.size());

        out_secret.explanation.clear();
        if (!target->sealed_explanation.empty() && target->sealed_explanation.size() >= QUENTRA_TAG_LEN) {
            const size_t ect_len = target->sealed_explanation.size() - QUENTRA_TAG_LEN;
            std::vector<uint8_t> exp_bytes;
            const quentra_status_t est = wasm_.open_isolated(
                wasm_key,
                gf2_add_u64(dom_tag, 0x4558504C41494E31ULL),
                target->sealed_explanation.data(),
                ect_len,
                target->sealed_explanation.data() + ect_len,
                exp_bytes
            );
            if (est == QUENTRA_OK) {
                out_secret.explanation.assign(reinterpret_cast<const char *>(exp_bytes.data()), exp_bytes.size());
                quentra_secure_zero(exp_bytes.data(), exp_bytes.size());
            }
        }

        out_secret.orbital_planets = planets;
        out_secret.orbital_repr_len = repr_len;
        out_secret.orbital_ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

const std::vector<VaultEntryView> &VaultManager::entries() const noexcept {
    return views_;
}

VaultTelemetry VaultManager::telemetry() const noexcept {
    VaultTelemetry t{};
    t.unlocked = unlocked_;
    t.vault_initialized = vault_exists();
    t.wasm_ready = wasm_.ready();
    t.asm_caps = quentra_asm_capabilities();
    t.sandbox = sandbox_.status();

    if (defense_ != nullptr) {
        (void)quentra_defense_status(defense_, &t.defense_level, &t.defense_score);
    }
    if (mesh_ != nullptr) {
        uint32_t win_bytes = 0u;
        (void)quentra_unified_mesh_status(
            mesh_,
            nullptr,
            nullptr,
            &t.send_epoch,
            &t.recv_epoch,
            &t.local_planets,
            &t.local_repr_len,
            &win_bytes
        );
    }
    return t;
}

}
