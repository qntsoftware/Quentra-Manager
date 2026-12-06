#ifndef QUENTRA_WIN_SANDBOX_HPP
#define QUENTRA_WIN_SANDBOX_HPP

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "quentra_abi.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace quentra_mgr {

struct SandboxStatus {
    bool dep_enabled = false;
    bool aslr_enabled = false;
    bool dynamic_code_blocked = false;
    bool child_process_blocked = false;
    bool extension_points_disabled = false;
    bool image_load_hardened = false;
    bool process_dacl_hardened = false;
    bool job_object_active = false;
    bool vault_dir_jailed = false;
    bool vault_acl_hardened = false;
    bool debugger_detected = false;
    bool capture_excluded = false;
};

class WinSandbox {
public:
    WinSandbox() noexcept;
    ~WinSandbox() noexcept;

    WinSandbox(const WinSandbox &) = delete;
    WinSandbox &operator=(const WinSandbox &) = delete;

    quentra_status_t activate(const std::wstring &vault_dir_override = L"") noexcept;
    void protect_window(HWND hwnd) noexcept;
    bool refresh_tamper_state() noexcept;

    SandboxStatus status() const noexcept;
    const std::wstring &vault_dir() const noexcept;

    bool is_safe_filename(const std::wstring &filename) const noexcept;
    quentra_status_t resolve_jailed_path(const std::wstring &filename, std::wstring &out_full_path) const noexcept;

    quentra_status_t write_vault_packet(const std::wstring &filename, const std::vector<uint8_t> &packet) const noexcept;
    quentra_status_t read_vault_packet(const std::wstring &filename, std::vector<uint8_t> &out_packet) const noexcept;
    quentra_status_t delete_vault_packet(const std::wstring &filename) const noexcept;
    quentra_status_t list_vault_packets(std::vector<std::wstring> &out_filenames) const noexcept;

    static bool lock_memory(void *ptr, size_t len) noexcept;
    static void unlock_memory(void *ptr, size_t len) noexcept;
    static bool protect_ram(void *ptr, size_t aligned_len) noexcept;
    static bool unprotect_ram(void *ptr, size_t aligned_len) noexcept;

private:
    quentra_status_t apply_mitigations() noexcept;
    quentra_status_t harden_process_dacl() noexcept;
    quentra_status_t apply_job_object() noexcept;
    quentra_status_t init_vault_directory(const std::wstring &dir_path) noexcept;
    bool verify_handle_inside_jail(HANDLE hFile) const noexcept;

    SandboxStatus status_;
    HANDLE job_handle_;
    std::wstring vault_dir_;
    std::wstring vault_dir_canonical_;
};

}

#endif
