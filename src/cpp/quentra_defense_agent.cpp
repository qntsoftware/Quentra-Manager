#include "quentra_defense_agent.hpp"

#include <new>

namespace quentra {

DefenseAgent::DefenseAgent(uint32_t lock_threshold) noexcept
    : score_(0u),
      lock_threshold_(lock_threshold == 0u ? 100u : lock_threshold),
      auth_failures_(0u),
      seq_failures_(0u),
      level_(QUENTRA_DEFENSE_NORMAL) {}

DefenseAgent::~DefenseAgent() noexcept {
    reset();
}

quentra_defense_level_t DefenseAgent::level() const noexcept {
    return level_;
}

uint32_t DefenseAgent::score() const noexcept {
    return score_;
}

quentra_defense_level_t DefenseAgent::compute_level() const noexcept {
    if (score_ >= lock_threshold_) {
        return QUENTRA_DEFENSE_LOCKED;
    }
    if (score_ >= (lock_threshold_ * 70u) / 100u) {
        return QUENTRA_DEFENSE_ROTATE;
    }
    if (score_ >= (lock_threshold_ * 30u) / 100u) {
        return QUENTRA_DEFENSE_ELEVATED;
    }
    return QUENTRA_DEFENSE_NORMAL;
}

uint32_t DefenseAgent::compute_backoff(quentra_defense_level_t lvl) const noexcept {
    switch (lvl) {
        case QUENTRA_DEFENSE_ELEVATED:
            return 50u;
        case QUENTRA_DEFENSE_ROTATE:
            return 250u;
        case QUENTRA_DEFENSE_LOCKED:
            return 1000u;
        case QUENTRA_DEFENSE_NORMAL:
        default:
            return 0u;
    }
}

quentra_status_t DefenseAgent::record_event(
    quentra_status_t event_status,
    uint64_t timing_jitter_ms,
    quentra_defense_level_t *out_level,
    uint32_t *out_backoff_ms
) noexcept {
    if (level_ == QUENTRA_DEFENSE_LOCKED) {
        if (out_level != nullptr) {
            *out_level = QUENTRA_DEFENSE_LOCKED;
        }
        if (out_backoff_ms != nullptr) {
            *out_backoff_ms = 1000u;
        }
        return QUENTRA_ERR_DEFENSE_LOCKED;
    }

    uint32_t penalty = 0u;
    if (event_status == QUENTRA_OK) {
        score_ = (score_ > 10u) ? (score_ - 10u) : 0u;
    } else if (event_status == QUENTRA_ERR_AUTH_FAILED) {
        ++auth_failures_;
        penalty = 35u + (auth_failures_ > 1u ? 10u : 0u);
    } else if (event_status == QUENTRA_ERR_STREAM_SEQUENCE ||
               event_status == QUENTRA_ERR_STREAM_TRUNCATED) {
        ++seq_failures_;
        penalty = 30u;
    } else if (event_status == QUENTRA_ERR_NONCE_REUSE) {
        penalty = 50u;
    } else if (event_status == QUENTRA_ERR_ORBITAL_EXPIRED) {
        penalty = 25u;
    } else if (event_status == QUENTRA_ERR_INVALID_MAGIC ||
               event_status == QUENTRA_ERR_INVALID_FLAGS ||
               event_status == QUENTRA_ERR_TRUNCATED_PACKET) {
        penalty = 20u;
    } else {
        penalty = 15u;
    }

    if (timing_jitter_ms > 200ULL) {
        penalty += 15u;
    }

    const uint32_t cap = lock_threshold_ + 100u;
    if (score_ + penalty > cap) {
        score_ = cap;
    } else {
        score_ += penalty;
    }

    level_ = compute_level();
    if (out_level != nullptr) {
        *out_level = level_;
    }
    if (out_backoff_ms != nullptr) {
        *out_backoff_ms = compute_backoff(level_);
    }

    return (level_ == QUENTRA_DEFENSE_LOCKED) ? QUENTRA_ERR_DEFENSE_LOCKED : QUENTRA_OK;
}

quentra_status_t DefenseAgent::recover_with_token(
    const uint8_t *token,
    size_t token_len,
    const uint8_t *expected_token,
    size_t expected_len
) noexcept {
    if (token == nullptr || expected_token == nullptr || token_len == 0u || expected_len == 0u) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (token_len != expected_len || quentra_ct_memcmp(token, expected_token, token_len) != 0) {
        return QUENTRA_ERR_AUTH_FAILED;
    }
    reset();
    return QUENTRA_OK;
}

void DefenseAgent::reset() noexcept {
    quentra_secure_zero(&score_, sizeof(score_));
    quentra_secure_zero(&auth_failures_, sizeof(auth_failures_));
    quentra_secure_zero(&seq_failures_, sizeof(seq_failures_));
    level_ = QUENTRA_DEFENSE_NORMAL;
}

}

struct quentra_defense_s {
    quentra::DefenseAgent agent;

    explicit quentra_defense_s(uint32_t lock_threshold) noexcept
        : agent(lock_threshold) {}
};

extern "C" {

quentra_status_t quentra_defense_create(
    uint32_t lock_threshold,
    quentra_defense_t **out_def
) {
    if (out_def == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    quentra_defense_t *d = new (std::nothrow) quentra_defense_s(lock_threshold);
    if (d == nullptr) {
        return QUENTRA_ERR_INTERNAL;
    }
    *out_def = d;
    return QUENTRA_OK;
}

quentra_status_t quentra_defense_record_event(
    quentra_defense_t *def,
    quentra_status_t event_status,
    uint64_t timing_jitter_ms,
    quentra_defense_level_t *out_level,
    uint32_t *out_backoff_ms
) {
    if (def == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return def->agent.record_event(event_status, timing_jitter_ms, out_level, out_backoff_ms);
}

quentra_status_t quentra_defense_status(
    const quentra_defense_t *def,
    quentra_defense_level_t *out_level,
    uint32_t *out_score
) {
    if (def == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (out_level != nullptr) {
        *out_level = def->agent.level();
    }
    if (out_score != nullptr) {
        *out_score = def->agent.score();
    }
    return QUENTRA_OK;
}

void quentra_defense_reset(quentra_defense_t *def) {
    if (def == nullptr) {
        return;
    }
    def->agent.reset();
}

quentra_status_t quentra_defense_recover_with_token(
    quentra_defense_t *def,
    const uint8_t *token,
    size_t token_len,
    const uint8_t *expected_token,
    size_t expected_len
) {
    if (def == nullptr) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    return def->agent.recover_with_token(token, token_len, expected_token, expected_len);
}

void quentra_defense_destroy(quentra_defense_t *def) {
    if (def == nullptr) {
        return;
    }
    def->agent.reset();
    delete def;
}

}
