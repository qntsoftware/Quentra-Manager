#include "quentra_abi.h"
#include "../src/vault/vault_manager.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char *name) {
    if (cond) {
        std::printf("[PASS] %s\n", name);
    } else {
        std::printf("[FAIL] %s\n", name);
        ++g_failures;
    }
}

bool bytes_contain_ascii(const std::vector<uint8_t> &haystack, const std::string &needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    for (size_t i = 0u; i + needle.size() <= haystack.size(); ++i) {
        if (std::memcmp(haystack.data() + i, needle.data(), needle.size()) == 0) {
            return true;
        }
    }
    return false;
}

std::vector<uint8_t> read_raw_file(const std::filesystem::path &p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

void test_win64_asm_kat() {
    uint64_t state[QUENTRA_BLOCK_WORDS] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint64_t rk[QUENTRA_BLOCK_WORDS] = {9, 10, 11, 12, 13, 14, 15, 16};
    quentra_asm_permute_block(state, rk, 16u);
    check(state[0] == 0x20A36B155F1C43ECULL, "Win64 MASM permute KAT state[0] == 20A36B155F1C43EC");

    uint8_t key[QUENTRA_MASTER_KEY_LEN];
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t nonce[QUENTRA_NONCE_LEN];
    for (size_t i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) key[i] = static_cast<uint8_t>(i);
    for (size_t i = 0u; i < QUENTRA_SALT_LEN; ++i) salt[i] = static_cast<uint8_t>(0x80u + i);
    for (size_t i = 0u; i < QUENTRA_NONCE_LEN; ++i) nonce[i] = static_cast<uint8_t>(0x40u + i);

    quentra_ctx_t *ctx = nullptr;
    check(quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, key, sizeof(key), &ctx) == QUENTRA_OK, "Quentra ctx create");
    const uint8_t msg[8] = {'K', 'A', 'T', '-', 'V', 'E', 'C', '1'};
    const uint8_t aad[4] = {'T', 'E', 'S', 'T'};
    uint8_t pkt[128] = {};
    size_t pkt_len = 0u;
    check(quentra_ctx_seal(ctx, salt, nonce, aad, sizeof(aad), msg, sizeof(msg), pkt, sizeof(pkt), &pkt_len) == QUENTRA_OK, "Quentra ctx seal");
    check(pkt[0] == 'Q' && pkt[1] == 'T' && pkt[2] == 'R' && pkt[3] == '1', "QTR1 header magic");
    check(pkt[80] == 0xF0u && pkt[81] == 0xA4u && pkt[82] == 0xEAu && pkt[83] == 0x18u, "Win64 MASM + Quentra KAT tag prefix == F0A4EA18");

    pkt[QUENTRA_HEADER_LEN + 2u] = static_cast<uint8_t>(pkt[QUENTRA_HEADER_LEN + 2u] + 1u);
    uint8_t dec[64] = {};
    std::memset(dec, 0xCC, sizeof(dec));
    size_t dec_len = 0u;
    check(quentra_ctx_open(ctx, pkt, pkt_len, aad, sizeof(aad), dec, sizeof(dec), &dec_len) == QUENTRA_ERR_AUTH_FAILED, "Verify-Before-Decrypt rejects tamper");
    check(dec[0] == 0xCC && dec[7] == 0xCC, "Verify-Before-Decrypt leaves plaintext buffer untouched");
    quentra_ctx_destroy(ctx);
}

void test_wasm_sandbox() {
    quentra_mgr::WasmSandbox wasm;
    check(wasm.init() == QUENTRA_OK, "WASM sandbox init");
    check(wasm.ready(), "WASM sandbox ready");
    check(wasm.import_count() == 0u, "WASM module has 0 host imports");
    check(wasm.linear_memory_bytes() == 131072u, "WASM linear memory bounded to 128 KB");

    uint8_t key[QUENTRA_WIDE_KEY_LEN];
    for (size_t i = 0u; i < sizeof(key); ++i) key[i] = static_cast<uint8_t>(i * 3u + 7u);
    const std::string secret = "P@ssw0rd_Wasm_Test!";
    std::vector<uint8_t> ct;
    uint8_t tag[QUENTRA_TAG_LEN] = {};
    check(wasm.seal_isolated(key, 0x1122334455667788ULL, reinterpret_cast<const uint8_t *>(secret.data()), secret.size(), ct, tag) == QUENTRA_OK, "WASM isolated seal");
    check(ct.size() == secret.size(), "WASM ciphertext length matches");
    check(!bytes_contain_ascii(ct, "P@ssw0rd"), "WASM ciphertext hides plaintext");

    std::vector<uint8_t> pt;
    check(wasm.open_isolated(key, 0x1122334455667788ULL, ct.data(), ct.size(), tag, pt) == QUENTRA_OK, "WASM isolated open");
    check(std::string(pt.begin(), pt.end()) == secret, "WASM decrypted secret matches");

    uint8_t bad_tag[QUENTRA_TAG_LEN];
    std::memcpy(bad_tag, tag, QUENTRA_TAG_LEN);
    bad_tag[0] = static_cast<uint8_t>(bad_tag[0] + 1u);
    std::vector<uint8_t> pt_fail(4, 0x55);
    check(wasm.open_isolated(key, 0x1122334455667788ULL, ct.data(), ct.size(), bad_tag, pt_fail) == QUENTRA_ERR_AUTH_FAILED, "WASM Verify-Before-Decrypt rejects bad tag");
    check(pt_fail.size() == 4 && pt_fail[0] == 0x55, "WASM failed open leaves output untouched");
}

void test_bidirectional_sandbox(const std::filesystem::path &test_dir) {
    quentra_mgr::WinSandbox sbx;
    check(sbx.activate(test_dir.wstring()) == QUENTRA_OK, "Windows bidirectional sandbox activate");
    const auto st = sbx.status();
    check(st.dep_enabled, "Sandbox DEP enabled");
    check(st.aslr_enabled, "Sandbox ASLR enabled");
    check(st.dynamic_code_blocked, "Sandbox DynamicCode blocked (inbound)");
    check(st.child_process_blocked, "Sandbox ChildProcessCreation blocked (outbound)");
    check(st.process_dacl_hardened, "Sandbox Process DACL hardened (inbound)");
    check(st.vault_dir_jailed, "Sandbox vault path jailed");

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"cmd.exe /c echo blocked";
    const BOOL spawned = CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
    check(spawned == FALSE, "Outbound child process creation blocked by kernel mitigation");
    if (spawned != FALSE) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    std::wstring dummy;
    check(sbx.resolve_jailed_path(L"..\\outside.qtr1", dummy) != QUENTRA_OK, "Path jail rejects parent traversal");
    check(sbx.resolve_jailed_path(L"a/b.qtr1", dummy) != QUENTRA_OK, "Path jail rejects slash");
    check(sbx.resolve_jailed_path(L"test.qtr1:ads", dummy) != QUENTRA_OK, "Path jail rejects ADS colon");

    std::vector<uint8_t> plain_bytes = {'p', 'l', 'a', 'i', 'n', 't', 'e', 'x', 't', '_', 'n', 'o', '_', 'q', 't', 'r', '1'};
    check(sbx.write_vault_packet(L"plain.qtr1", plain_bytes) == QUENTRA_ERR_INVALID_MAGIC, "Path jail rejects non-QTR1 disk write");
}

void test_vault_manager_flow(const std::filesystem::path &vault_dir) {
    std::error_code ec;
    std::filesystem::remove_all(vault_dir, ec);

    {
        quentra_mgr::VaultManager mgr;
        check(mgr.startup(vault_dir.wstring()) == QUENTRA_OK, "VaultManager startup");
        check(!mgr.vault_exists(), "Vault initially uninitialized");
        check(mgr.initialize_vault("MasterKey#2026!") == QUENTRA_OK, "Initialize vault");
        check(mgr.vault_exists(), "Vault master file created");

        std::string id1;
        std::string id2;
        check(mgr.add_entry("youtube.com", "deneme", "YtSecretPass99!", "", &id1) == QUENTRA_OK, "Add entry without optional explanation");
        check(mgr.add_entry("github.com", "efdee", "GhToken$777", "Work repository token", &id2) == QUENTRA_OK, "Add entry with optional explanation");
        check(mgr.entries().size() == 2u, "Listing contains 2 entries");

        bool found_yt = false;
        for (const auto &v : mgr.entries()) {
            if (v.site == "youtube.com" && v.username == "deneme" && !v.has_explanation) {
                found_yt = true;
            }
        }
        check(found_yt, "Listing exposes site and username without explanation");

        for (const auto &dir_entry : std::filesystem::directory_iterator(vault_dir)) {
            const auto raw = read_raw_file(dir_entry.path());
            check(raw.size() >= QUENTRA_MIN_PACKET_LEN && raw[0] == 'Q' && raw[1] == 'T' && raw[2] == 'R' && raw[3] == '1', "Disk file is valid QTR1 packet");
            check(!bytes_contain_ascii(raw, "youtube.com"), "No plaintext site on disk");
            check(!bytes_contain_ascii(raw, "deneme"), "No plaintext username on disk");
            check(!bytes_contain_ascii(raw, "YtSecretPass99!"), "No plaintext password 1 on disk");
            check(!bytes_contain_ascii(raw, "GhToken$777"), "No plaintext password 2 on disk");
            check(!bytes_contain_ascii(raw, "Work repository token"), "No plaintext explanation on disk");
        }

        quentra_mgr::RevealedSecret sec;
        const uint64_t t0 = 100000ULL;
        check(mgr.reveal_entry_orbital_at(id1, t0, t0 + 999ULL, sec) == QUENTRA_OK, "1s Orbital Key resolves at +999ms");
        check(sec.password == "YtSecretPass99!", "Revealed password matches");
        check(sec.explanation.empty(), "Optional explanation remains empty");

        quentra_mgr::RevealedSecret sec_exp;
        check(mgr.reveal_entry_orbital_at(id1, t0, t0 + 1001ULL, sec_exp) == QUENTRA_ERR_ORBITAL_EXPIRED, "1s Orbital Key expires at +1001ms");
        check(sec_exp.password.empty(), "Expired reveal writes no password");

        quentra_mgr::RevealedSecret sec2;
        check(mgr.reveal_entry_orbital_at(id2, t0, t0 + 500ULL, sec2) == QUENTRA_OK, "Reveal entry 2 within 1s");
        check(sec2.password == "GhToken$777" && sec2.explanation == "Work repository token", "Revealed password and explanation match");

        mgr.lock_vault();
        check(!mgr.is_unlocked(), "Vault locked");
    }

    {
        quentra_mgr::VaultManager mgr2;
        check(mgr2.startup(vault_dir.wstring()) == QUENTRA_OK, "VaultManager reopen startup");
        check(mgr2.vault_exists(), "Vault persists on disk");
        check(mgr2.unlock_vault("WrongPassphrase") == QUENTRA_ERR_AUTH_FAILED, "Wrong passphrase rejected by Verify-Before-Decrypt");
        check(mgr2.unlock_vault("MasterKey#2026!") == QUENTRA_OK, "Correct passphrase unlocks persisted vault");
        check(mgr2.entries().size() == 2u, "Persisted 2 entries reloaded");

        if (!mgr2.entries().empty()) {
            const std::string del_id = mgr2.entries()[0].id;
            check(mgr2.delete_entry(del_id) == QUENTRA_OK, "Delete entry");
            check(mgr2.entries().size() == 1u, "Remaining entry count is 1");
        }

        mgr2.lock_vault();
        check(mgr2.unlock_vault("Bad1") == QUENTRA_ERR_AUTH_FAILED, "Defense strike 1");
        check(mgr2.unlock_vault("Bad2") == QUENTRA_ERR_AUTH_FAILED, "Defense strike 2");
        const quentra_status_t lock_st = mgr2.unlock_vault("Bad3");
        check(lock_st == QUENTRA_ERR_DEFENSE_LOCKED || mgr2.is_defense_locked(), "Adaptive Defense locks after repeated auth failures");
    }

    std::filesystem::remove_all(vault_dir, ec);
}

}

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("STARTING QUENTRA-MANAGER TESTS\n");
    const std::filesystem::path base = std::filesystem::temp_directory_path() / "quentra_mgr_test_vault";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    test_win64_asm_kat();
    test_wasm_sandbox();
    test_bidirectional_sandbox(base / "sbx");
    test_vault_manager_flow(base / "vault");

    std::filesystem::remove_all(base, ec);
    std::printf("\nTotal failures: %d\n", g_failures);
    return (g_failures == 0) ? 0 : 1;
}
