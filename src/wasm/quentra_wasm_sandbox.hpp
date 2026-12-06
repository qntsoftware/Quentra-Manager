#ifndef QUENTRA_WASM_SANDBOX_HPP
#define QUENTRA_WASM_SANDBOX_HPP

#include "quentra_abi.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace quentra_mgr {

class WasmSandbox {
public:
    WasmSandbox() noexcept;
    ~WasmSandbox() noexcept;

    WasmSandbox(const WasmSandbox &) = delete;
    WasmSandbox &operator=(const WasmSandbox &) = delete;

    quentra_status_t init(const uint8_t *wasm_bytes = nullptr, size_t wasm_len = 0u) noexcept;
    bool ready() const noexcept;
    size_t linear_memory_bytes() const noexcept;
    size_t import_count() const noexcept;

    quentra_status_t seal_isolated(
        const uint8_t key_64b[QUENTRA_WIDE_KEY_LEN],
        uint64_t domain_tag,
        const uint8_t *plaintext,
        size_t plaintext_len,
        std::vector<uint8_t> &out_ciphertext,
        uint8_t out_tag_32b[QUENTRA_TAG_LEN]
    ) noexcept;

    quentra_status_t open_isolated(
        const uint8_t key_64b[QUENTRA_WIDE_KEY_LEN],
        uint64_t domain_tag,
        const uint8_t *ciphertext,
        size_t ciphertext_len,
        const uint8_t expected_tag_32b[QUENTRA_TAG_LEN],
        std::vector<uint8_t> &out_plaintext
    ) noexcept;

    void wipe_memory() noexcept;
    void destroy() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}

#endif
