#ifndef QUENTRA_VAULT_MANAGER_HPP
#define QUENTRA_VAULT_MANAGER_HPP

#include "quentra_abi.h"
#include "../sandbox/win_sandbox.hpp"
#include "../wasm/quentra_wasm_sandbox.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace quentra_mgr {

struct VaultEntryView {
    std::string id;
    std::wstring filename;
    std::string site;
    std::string username;
    bool has_explanation = false;
    uint64_t created_ms = 0ULL;
};

struct RevealedSecret {
    std::string password;
    std::string explanation;
    uint32_t orbital_planets = 0u;
    uint32_t orbital_repr_len = 0u;
    uint64_t orbital_ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;

    ~RevealedSecret() noexcept {
        if (!password.empty()) {
            quentra_secure_zero(password.data(), password.size());
            password.clear();
        }
        if (!explanation.empty()) {
            quentra_secure_zero(explanation.data(), explanation.size());
            explanation.clear();
        }
    }
};

struct VaultTelemetry {
    bool unlocked = false;
    bool vault_initialized = false;
    bool wasm_ready = false;
    uint32_t asm_caps = 0u;
    quentra_defense_level_t defense_level = QUENTRA_DEFENSE_NORMAL;
    uint32_t defense_score = 0u;
    uint32_t local_planets = 0u;
    uint32_t local_repr_len = 0u;
    uint64_t send_epoch = 0ULL;
    uint64_t recv_epoch = 0ULL;
    SandboxStatus sandbox{};
};

class VaultManager {
public:
    VaultManager() noexcept;
    ~VaultManager() noexcept;

    VaultManager(const VaultManager &) = delete;
    VaultManager &operator=(const VaultManager &) = delete;

    quentra_status_t startup(const std::wstring &vault_dir_override = L"") noexcept;
    void bind_window(HWND hwnd) noexcept;

    bool vault_exists() const noexcept;
    bool is_unlocked() const noexcept;
    bool is_defense_locked() const noexcept;

    quentra_status_t initialize_vault(const std::string &master_passphrase) noexcept;
    quentra_status_t unlock_vault(const std::string &master_passphrase) noexcept;
    void lock_vault() noexcept;

    quentra_status_t add_entry(
        const std::string &site,
        const std::string &username,
        const std::string &password,
        const std::string &explanation,
        std::string *out_id = nullptr
    ) noexcept;

    quentra_status_t delete_entry(const std::string &id) noexcept;

    quentra_status_t reveal_entry_orbital(
        const std::string &id,
        RevealedSecret &out_secret
    ) noexcept;

    quentra_status_t reveal_entry_orbital_at(
        const std::string &id,
        uint64_t key_created_ms,
        uint64_t now_ms,
        RevealedSecret &out_secret
    ) noexcept;

    const std::vector<VaultEntryView> &entries() const noexcept;
    VaultTelemetry telemetry() const noexcept;

    static uint64_t current_time_ms() noexcept;

private:
    struct EntryCache {
        VaultEntryView view;
        std::vector<uint8_t> sealed_inner_password;
        std::vector<uint8_t> sealed_explanation;
    };

    quentra_status_t refresh_entries_locked() noexcept;
    quentra_status_t derive_entry_mesh_aad(
        const std::string &id,
        const uint8_t entry_salt[QUENTRA_SALT_LEN],
        uint8_t out_aad_prefix[64]
    ) const noexcept;
    quentra_status_t derive_entry_base_nonce(
        const std::string &id,
        const uint8_t entry_salt[QUENTRA_SALT_LEN],
        uint8_t out_nonce[QUENTRA_NONCE_LEN]
    ) const noexcept;
    quentra_status_t derive_wasm_key(
        const std::string &id,
        const std::string &site,
        const std::string &username,
        uint8_t out_key_64b[QUENTRA_WIDE_KEY_LEN]
    ) const noexcept;
    uint64_t compute_platform_tag() const noexcept;
    void check_tamper_and_record() noexcept;
    void wipe_session_keys() noexcept;

    WinSandbox sandbox_;
    WasmSandbox wasm_;
    quentra_defense_t *defense_;
    quentra_unified_mesh_t *mesh_;

    alignas(16) uint8_t master_key_[QUENTRA_MASTER_KEY_LEN];
    alignas(16) uint8_t vault_salt_[QUENTRA_SALT_LEN];
    uint64_t platform_tag_;
    bool unlocked_;
    bool keys_locked_in_ram_;

    std::vector<VaultEntryView> views_;
    std::vector<EntryCache> cache_;
};

}

#endif
