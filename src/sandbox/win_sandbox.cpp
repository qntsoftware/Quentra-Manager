#include "win_sandbox.hpp"

#include <aclapi.h>
#include <dpapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstring>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace quentra_mgr {

namespace {

constexpr size_t MAX_VAULT_FILE_BYTES = 16u * 1024u * 1024u;

struct LocalFreeGuard {
    HLOCAL ptr = nullptr;
    ~LocalFreeGuard() noexcept {
        if (ptr != nullptr) {
            LocalFree(ptr);
        }
    }
};

struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    ~HandleGuard() noexcept {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) {
            CloseHandle(h);
        }
    }
};

std::wstring get_executable_directory() {
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (len == 0u || len >= (sizeof(buf) / sizeof(buf[0]))) {
        return L".";
    }
    std::wstring path(buf, len);
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return L".";
    }
    return path.substr(0u, pos);
}

std::wstring canonicalize_path(const std::wstring &p) {
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD len = GetFullPathNameW(p.c_str(), static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])), buf, nullptr);
    if (len == 0u || len >= (sizeof(buf) / sizeof(buf[0]))) {
        return L"";
    }
    std::wstring out(buf, len);
    while (out.size() > 3u && (out.back() == L'\\' || out.back() == L'/')) {
        out.pop_back();
    }
    return out;
}

bool starts_with_icase(const std::wstring &haystack, const std::wstring &prefix) {
    if (haystack.size() < prefix.size()) {
        return false;
    }
    return _wcsnicmp(haystack.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool has_qtr1_header(const std::vector<uint8_t> &packet) noexcept {
    if (packet.size() < QUENTRA_MIN_PACKET_LEN) {
        return false;
    }
    return packet[0] == QUENTRA_MAGIC_0 &&
           packet[1] == QUENTRA_MAGIC_1 &&
           packet[2] == QUENTRA_MAGIC_2 &&
           packet[3] == QUENTRA_MAGIC_3;
}

}

WinSandbox::WinSandbox() noexcept
    : status_{}, job_handle_(nullptr), vault_dir_{}, vault_dir_canonical_{} {}

WinSandbox::~WinSandbox() noexcept {
    if (job_handle_ != nullptr) {
        CloseHandle(job_handle_);
        job_handle_ = nullptr;
    }
}

quentra_status_t WinSandbox::activate(const std::wstring &vault_dir_override) noexcept {
    try {
        (void)apply_mitigations();
        (void)harden_process_dacl();
        (void)apply_job_object();
        (void)refresh_tamper_state();

        std::wstring target_dir = vault_dir_override;
        if (target_dir.empty()) {
            target_dir = get_executable_directory() + L"\\password";
        }
        return init_vault_directory(target_dir);
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t WinSandbox::apply_mitigations() noexcept {
    PROCESS_MITIGATION_DEP_POLICY dep{};
    dep.Enable = 1;
    dep.Permanent = 1;
    if (SetProcessMitigationPolicy(ProcessDEPPolicy, &dep, sizeof(dep)) != FALSE ||
        IsProcessorFeaturePresent(PF_NX_ENABLED) != FALSE) {
        status_.dep_enabled = true;
    }

    PROCESS_MITIGATION_ASLR_POLICY aslr{};
    aslr.EnableBottomUpRandomization = 1;
    aslr.EnableForceRelocateImages = 1;
    aslr.EnableHighEntropy = 1;
    aslr.DisallowStrippedImages = 1;
    if (SetProcessMitigationPolicy(ProcessASLRPolicy, &aslr, sizeof(aslr)) != FALSE) {
        status_.aslr_enabled = true;
    }

    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyn{};
    dyn.ProhibitDynamicCode = 1;
    dyn.AllowThreadOptOut = 0;
    if (SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dyn, sizeof(dyn)) != FALSE) {
        status_.dynamic_code_blocked = true;
    }

    PROCESS_MITIGATION_CHILD_PROCESS_POLICY child{};
    child.NoChildProcessCreation = 1;
    if (SetProcessMitigationPolicy(ProcessChildProcessPolicy, &child, sizeof(child)) != FALSE) {
        status_.child_process_blocked = true;
    }

    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;
    if (SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ext, sizeof(ext)) != FALSE) {
        status_.extension_points_disabled = true;
    }

    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1;
    img.PreferSystem32Images = 1;
    if (SetProcessMitigationPolicy(ProcessImageLoadPolicy, &img, sizeof(img)) != FALSE) {
        status_.image_load_hardened = true;
    }

    return QUENTRA_OK;
}

quentra_status_t WinSandbox::harden_process_dacl() noexcept {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    HandleGuard token_guard{token};

    DWORD needed = 0u;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0u, &needed);
    if (needed == 0u) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    std::vector<uint8_t> user_buf(needed);
    if (GetTokenInformation(token, TokenUser, user_buf.data(), needed, &needed) == FALSE) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    PSID user_sid = reinterpret_cast<TOKEN_USER *>(user_buf.data())->User.Sid;
    PSID system_sid = nullptr;
    if (ConvertStringSidToSidW(L"S-1-5-18", &system_sid) == FALSE) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    LocalFreeGuard sys_guard{system_sid};

    EXPLICIT_ACCESS_W ea[2] = {};
    ea[0].grfAccessPermissions = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = static_cast<LPWSTR>(user_sid);

    ea[1].grfAccessPermissions = PROCESS_ALL_ACCESS;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = static_cast<LPWSTR>(system_sid);

    PACL new_dacl = nullptr;
    if (SetEntriesInAclW(2u, ea, nullptr, &new_dacl) != ERROR_SUCCESS) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    LocalFreeGuard acl_guard{new_dacl};

    const DWORD res = SetSecurityInfo(
        GetCurrentProcess(),
        SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        new_dacl,
        nullptr
    );
    if (res == ERROR_SUCCESS) {
        status_.process_dacl_hardened = true;
        return QUENTRA_OK;
    }
    return QUENTRA_ERR_STATE_INVALID;
}

quentra_status_t WinSandbox::apply_job_object() noexcept {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job == nullptr) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext{};
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    ext.BasicLimitInformation.ActiveProcessLimit = 1u;

    if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, &ext, sizeof(ext)) == FALSE) {
        CloseHandle(job);
        return QUENTRA_ERR_STATE_INVALID;
    }

    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass =
        JOB_OBJECT_UILIMIT_EXITWINDOWS |
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        JOB_OBJECT_UILIMIT_GLOBALATOMS |
        JOB_OBJECT_UILIMIT_DESKTOP |
        JOB_OBJECT_UILIMIT_HANDLES;

    (void)SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));

    if (AssignProcessToJobObject(job, GetCurrentProcess()) != FALSE) {
        job_handle_ = job;
        status_.job_object_active = true;
        return QUENTRA_OK;
    }

    BOOL in_job = FALSE;
    (void)IsProcessInJob(GetCurrentProcess(), nullptr, &in_job);
    CloseHandle(job);
    if (in_job != FALSE) {
        status_.job_object_active = true;
        return QUENTRA_OK;
    }
    return QUENTRA_ERR_STATE_INVALID;
}

quentra_status_t WinSandbox::init_vault_directory(const std::wstring &dir_path) noexcept {
    const std::wstring canon = canonicalize_path(dir_path);
    if (canon.empty()) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    for (size_t pos = 3u; pos < canon.size(); ++pos) {
        if (canon[pos] == L'\\' || canon[pos] == L'/') {
            const std::wstring sub = canon.substr(0u, pos);
            if (!sub.empty() && GetFileAttributesW(sub.c_str()) == INVALID_FILE_ATTRIBUTES) {
                (void)CreateDirectoryW(sub.c_str(), nullptr);
            }
        }
    }

    const DWORD attr = GetFileAttributesW(canon.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        if (CreateDirectoryW(canon.c_str(), nullptr) == FALSE) {
            const DWORD err = GetLastError();
            if (err != ERROR_ALREADY_EXISTS) {
                return QUENTRA_ERR_STATE_INVALID;
            }
        }
    } else {
        if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0u || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
            return QUENTRA_ERR_STATE_INVALID;
        }
    }

    HANDLE dir_handle = CreateFileW(
        canon.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (dir_handle == INVALID_HANDLE_VALUE) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    HandleGuard dir_guard{dir_handle};

    wchar_t final_buf[MAX_PATH * 4] = {};
    const DWORD flen = GetFinalPathNameByHandleW(
        dir_handle,
        final_buf,
        static_cast<DWORD>(sizeof(final_buf) / sizeof(final_buf[0])),
        FILE_NAME_NORMALIZED
    );
    if (flen == 0u || flen >= (sizeof(final_buf) / sizeof(final_buf[0]))) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    vault_dir_ = canon;
    vault_dir_canonical_ = std::wstring(final_buf, flen);
    while (vault_dir_canonical_.size() > 4u && vault_dir_canonical_.back() == L'\\') {
        vault_dir_canonical_.pop_back();
    }
    status_.vault_dir_jailed = true;

    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE) {
        HandleGuard token_guard{token};
        DWORD needed = 0u;
        (void)GetTokenInformation(token, TokenUser, nullptr, 0u, &needed);
        if (needed > 0u) {
            std::vector<uint8_t> ubuf(needed);
            if (GetTokenInformation(token, TokenUser, ubuf.data(), needed, &needed) != FALSE) {
                PSID user_sid = reinterpret_cast<TOKEN_USER *>(ubuf.data())->User.Sid;
                EXPLICIT_ACCESS_W ea{};
                ea.grfAccessPermissions = FILE_ALL_ACCESS;
                ea.grfAccessMode = SET_ACCESS;
                ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
                ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
                ea.Trustee.ptstrName = static_cast<LPWSTR>(user_sid);

                PACL dir_dacl = nullptr;
                if (SetEntriesInAclW(1u, &ea, nullptr, &dir_dacl) == ERROR_SUCCESS) {
                    LocalFreeGuard acl_guard{dir_dacl};
                    if (SetSecurityInfo(
                            dir_handle,
                            SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            nullptr,
                            nullptr,
                            dir_dacl,
                            nullptr) == ERROR_SUCCESS) {
                        status_.vault_acl_hardened = true;
                    }
                }
            }
        }
    }

    return QUENTRA_OK;
}

void WinSandbox::protect_window(HWND hwnd) noexcept {
    if (hwnd == nullptr) {
        return;
    }
    if (SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != FALSE) {
        status_.capture_excluded = true;
    }
}

bool WinSandbox::refresh_tamper_state() noexcept {
    BOOL remote = FALSE;
    (void)CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    const bool local = (IsDebuggerPresent() != FALSE);
    status_.debugger_detected = local || (remote != FALSE);
    return status_.debugger_detected;
}

SandboxStatus WinSandbox::status() const noexcept {
    return status_;
}

const std::wstring &WinSandbox::vault_dir() const noexcept {
    return vault_dir_;
}

bool WinSandbox::is_safe_filename(const std::wstring &filename) const noexcept {
    if (filename.empty() || filename.size() > 96u) {
        return false;
    }
    if (filename == L"." || filename == L"..") {
        return false;
    }
    if (filename.find(L"..") != std::wstring::npos) {
        return false;
    }
    for (wchar_t ch : filename) {
        const bool is_alpha = (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z');
        const bool is_digit = (ch >= L'0' && ch <= L'9');
        const bool is_punct = (ch == L'_' || ch == L'-' || ch == L'.');
        if (!is_alpha && !is_digit && !is_punct) {
            return false;
        }
    }
    return true;
}

quentra_status_t WinSandbox::resolve_jailed_path(const std::wstring &filename, std::wstring &out_full_path) const noexcept {
    if (!status_.vault_dir_jailed || !is_safe_filename(filename)) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    try {
        const std::wstring candidate = canonicalize_path(vault_dir_ + L"\\" + filename);
        const std::wstring prefix = vault_dir_ + L"\\";
        if (candidate.size() <= prefix.size() || !starts_with_icase(candidate, prefix)) {
            return QUENTRA_ERR_INVALID_ARG;
        }
        out_full_path = candidate;
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

bool WinSandbox::verify_handle_inside_jail(HANDLE hFile) const noexcept {
    if (hFile == INVALID_HANDLE_VALUE || vault_dir_canonical_.empty()) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(hFile, &info) == FALSE) {
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
        return false;
    }
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD len = GetFinalPathNameByHandleW(
        hFile,
        buf,
        static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])),
        FILE_NAME_NORMALIZED
    );
    if (len == 0u || len >= (sizeof(buf) / sizeof(buf[0]))) {
        return false;
    }
    const std::wstring final_path(buf, len);
    const std::wstring prefix = vault_dir_canonical_ + L"\\";
    return final_path.size() > prefix.size() && starts_with_icase(final_path, prefix);
}

quentra_status_t WinSandbox::write_vault_packet(const std::wstring &filename, const std::vector<uint8_t> &packet) const noexcept {
    if (!has_qtr1_header(packet) || packet.size() > MAX_VAULT_FILE_BYTES) {
        return QUENTRA_ERR_INVALID_MAGIC;
    }

    std::wstring final_target;
    const quentra_status_t rst = resolve_jailed_path(filename, final_target);
    if (rst != QUENTRA_OK) {
        return rst;
    }

    std::wstring tmp_target;
    const quentra_status_t tst = resolve_jailed_path(filename + L".tmp", tmp_target);
    if (tst != QUENTRA_OK) {
        return tst;
    }

    HANDLE hFile = CreateFileW(
        tmp_target.c_str(),
        GENERIC_WRITE | GENERIC_READ,
        0u,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return QUENTRA_ERR_INTERNAL;
    }

    {
        HandleGuard guard{hFile};
        if (!verify_handle_inside_jail(hFile)) {
            (void)DeleteFileW(tmp_target.c_str());
            return QUENTRA_ERR_STATE_INVALID;
        }

        size_t offset = 0u;
        while (offset < packet.size()) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(packet.size() - offset, 65536u));
            DWORD written = 0u;
            if (WriteFile(hFile, packet.data() + offset, chunk, &written, nullptr) == FALSE || written != chunk) {
                return QUENTRA_ERR_INTERNAL;
            }
            offset += written;
        }
        (void)FlushFileBuffers(hFile);
    }

    if (MoveFileExW(tmp_target.c_str(), final_target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == FALSE) {
        (void)DeleteFileW(tmp_target.c_str());
        return QUENTRA_ERR_INTERNAL;
    }
    return QUENTRA_OK;
}

quentra_status_t WinSandbox::read_vault_packet(const std::wstring &filename, std::vector<uint8_t> &out_packet) const noexcept {
    std::wstring target;
    const quentra_status_t rst = resolve_jailed_path(filename, target);
    if (rst != QUENTRA_OK) {
        return rst;
    }

    HANDLE hFile = CreateFileW(
        target.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return QUENTRA_ERR_TRUNCATED_PACKET;
    }
    HandleGuard guard{hFile};

    if (!verify_handle_inside_jail(hFile)) {
        return QUENTRA_ERR_STATE_INVALID;
    }

    LARGE_INTEGER fsize{};
    if (GetFileSizeEx(hFile, &fsize) == FALSE || fsize.QuadPart < 0 ||
        static_cast<uint64_t>(fsize.QuadPart) > MAX_VAULT_FILE_BYTES) {
        return QUENTRA_ERR_OVERFLOW;
    }

    try {
        out_packet.resize(static_cast<size_t>(fsize.QuadPart));
        size_t offset = 0u;
        while (offset < out_packet.size()) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(out_packet.size() - offset, 65536u));
            DWORD bytes_read = 0u;
            if (ReadFile(hFile, out_packet.data() + offset, chunk, &bytes_read, nullptr) == FALSE || bytes_read == 0u) {
                quentra_secure_zero(out_packet.data(), out_packet.size());
                out_packet.clear();
                return QUENTRA_ERR_TRUNCATED_PACKET;
            }
            offset += bytes_read;
        }
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

quentra_status_t WinSandbox::delete_vault_packet(const std::wstring &filename) const noexcept {
    std::wstring target;
    const quentra_status_t rst = resolve_jailed_path(filename, target);
    if (rst != QUENTRA_OK) {
        return rst;
    }

    {
        HANDLE hFile = CreateFileW(
            target.c_str(),
            GENERIC_WRITE | GENERIC_READ,
            0u,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        );
        if (hFile == INVALID_HANDLE_VALUE) {
            return QUENTRA_ERR_STATE_INVALID;
        }
        HandleGuard guard{hFile};
        if (!verify_handle_inside_jail(hFile)) {
            return QUENTRA_ERR_STATE_INVALID;
        }
        LARGE_INTEGER fsize{};
        if (GetFileSizeEx(hFile, &fsize) != FALSE && fsize.QuadPart > 0 &&
            static_cast<uint64_t>(fsize.QuadPart) <= MAX_VAULT_FILE_BYTES) {
            std::vector<uint8_t> zeros(4096u, 0u);
            uint64_t rem = static_cast<uint64_t>(fsize.QuadPart);
            while (rem > 0ULL) {
                const DWORD chunk = static_cast<DWORD>(std::min<uint64_t>(rem, zeros.size()));
                DWORD written = 0u;
                if (WriteFile(hFile, zeros.data(), chunk, &written, nullptr) == FALSE || written == 0u) {
                    break;
                }
                rem -= written;
            }
            (void)FlushFileBuffers(hFile);
        }
    }

    return (DeleteFileW(target.c_str()) != FALSE) ? QUENTRA_OK : QUENTRA_ERR_INTERNAL;
}

quentra_status_t WinSandbox::list_vault_packets(std::vector<std::wstring> &out_filenames) const noexcept {
    if (!status_.vault_dir_jailed) {
        return QUENTRA_ERR_STATE_INVALID;
    }
    try {
        out_filenames.clear();
        const std::wstring pattern = vault_dir_ + L"\\*.qtr1";
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            return (err == ERROR_FILE_NOT_FOUND) ? QUENTRA_OK : QUENTRA_ERR_INTERNAL;
        }

        do {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0u &&
                (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0u) {
                const std::wstring name(fd.cFileName);
                if (is_safe_filename(name)) {
                    out_filenames.push_back(name);
                }
            }
        } while (FindNextFileW(hFind, &fd) != FALSE);

        FindClose(hFind);
        std::sort(out_filenames.begin(), out_filenames.end());
        return QUENTRA_OK;
    } catch (...) {
        return QUENTRA_ERR_INTERNAL;
    }
}

bool WinSandbox::lock_memory(void *ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0u) {
        return false;
    }
    return VirtualLock(ptr, len) != FALSE;
}

void WinSandbox::unlock_memory(void *ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0u) {
        return;
    }
    (void)VirtualUnlock(ptr, len);
}

bool WinSandbox::protect_ram(void *ptr, size_t aligned_len) noexcept {
    if (ptr == nullptr || aligned_len == 0u || (aligned_len % CRYPTPROTECTMEMORY_BLOCK_SIZE) != 0u) {
        return false;
    }
    return CryptProtectMemory(ptr, static_cast<DWORD>(aligned_len), CRYPTPROTECTMEMORY_SAME_PROCESS) != FALSE;
}

bool WinSandbox::unprotect_ram(void *ptr, size_t aligned_len) noexcept {
    if (ptr == nullptr || aligned_len == 0u || (aligned_len % CRYPTPROTECTMEMORY_BLOCK_SIZE) != 0u) {
        return false;
    }
    return CryptUnprotectMemory(ptr, static_cast<DWORD>(aligned_len), CRYPTPROTECTMEMORY_SAME_PROCESS) != FALSE;
}

}
