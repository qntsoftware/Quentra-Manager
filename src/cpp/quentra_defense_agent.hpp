#ifndef QUENTRA_DEFENSE_AGENT_HPP
#define QUENTRA_DEFENSE_AGENT_HPP

#include "quentra_abi.h"

#include <cstdint>

namespace quentra {

class DefenseAgent {
public:
    explicit DefenseAgent(uint32_t lock_threshold = 100u) noexcept;
    ~DefenseAgent() noexcept;

    DefenseAgent(const DefenseAgent &) = delete;
    DefenseAgent &operator=(const DefenseAgent &) = delete;
    DefenseAgent(DefenseAgent &&) = delete;
    DefenseAgent &operator=(DefenseAgent &&) = delete;

    quentra_defense_level_t level() const noexcept;
    uint32_t score() const noexcept;

    quentra_status_t record_event(
        quentra_status_t event_status,
        uint64_t timing_jitter_ms,
        quentra_defense_level_t *out_level,
        uint32_t *out_backoff_ms
    ) noexcept;

    quentra_status_t recover_with_token(
        const uint8_t *token,
        size_t token_len,
        const uint8_t *expected_token,
        size_t expected_len
    ) noexcept;

    void reset() noexcept;

private:
    quentra_defense_level_t compute_level() const noexcept;
    uint32_t compute_backoff(quentra_defense_level_t lvl) const noexcept;

    uint32_t score_;
    uint32_t lock_threshold_;
    uint32_t auth_failures_;
    uint32_t seq_failures_;
    quentra_defense_level_t level_;
};

}

#endif
