#include "quentra_abi.h"

#include <string.h>

quentra_os_class_t quentra_detect_os_class(void) {
#if defined(__EMSCRIPTEN__) || defined(__wasm__)
    return QUENTRA_OS_WASM;
#elif defined(_WIN32)
    return QUENTRA_OS_WINDOWS;
#elif defined(__ANDROID__)
    return QUENTRA_OS_ANDROID;
#elif defined(__APPLE__)
    return QUENTRA_OS_MACOS;
#elif defined(__linux__)
    return QUENTRA_OS_LINUX;
#else
    return QUENTRA_OS_EMBEDDED;
#endif
}

quentra_status_t quentra_vault_get_spec(
    quentra_target_t              target,
    quentra_vault_profile_spec_t *out_spec
) {
    if (out_spec == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    memset(out_spec, 0, sizeof(*out_spec));
    out_spec->target = target;
    out_spec->orbital_ttl_ms = QUENTRA_ORBITAL_DEFAULT_TTL_MS;

    switch (target) {
        case QUENTRA_TARGET_DESKTOP:
            out_spec->crypto_profile = QUENTRA_PROFILE_HYBRID_EXPERIMENTAL;
            out_spec->epoch_interval = 64ULL;
            out_spec->chunk_size = 65536u;
            out_spec->kdf_iterations = 2048u;
            out_spec->defense_lock_threshold = 100u;
            return QUENTRA_OK;
        case QUENTRA_TARGET_SERVER:
            out_spec->crypto_profile = QUENTRA_PROFILE_PQ_STANDARD;
            out_spec->epoch_interval = 128ULL;
            out_spec->chunk_size = 262144u;
            out_spec->kdf_iterations = 1024u;
            out_spec->defense_lock_threshold = 120u;
            return QUENTRA_OK;
        case QUENTRA_TARGET_MOBILE:
            out_spec->crypto_profile = QUENTRA_PROFILE_WASM_LIGHT;
            out_spec->epoch_interval = 32ULL;
            out_spec->chunk_size = 32768u;
            out_spec->kdf_iterations = 1024u;
            out_spec->defense_lock_threshold = 90u;
            return QUENTRA_OK;
        case QUENTRA_TARGET_WEB_WASM:
            out_spec->crypto_profile = QUENTRA_PROFILE_WASM_LIGHT;
            out_spec->epoch_interval = 32ULL;
            out_spec->chunk_size = 16384u;
            out_spec->kdf_iterations = 512u;
            out_spec->defense_lock_threshold = 90u;
            return QUENTRA_OK;
        case QUENTRA_TARGET_PASSWORD_VAULT:
            out_spec->crypto_profile = QUENTRA_PROFILE_PQ_STANDARD;
            out_spec->epoch_interval = 16ULL;
            out_spec->chunk_size = 4096u;
            out_spec->kdf_iterations = 4096u;
            out_spec->defense_lock_threshold = 100u;
            return QUENTRA_OK;
        case QUENTRA_TARGET_APP_STATE:
            out_spec->crypto_profile = QUENTRA_PROFILE_HYBRID_EXPERIMENTAL;
            out_spec->epoch_interval = 32ULL;
            out_spec->chunk_size = 16384u;
            out_spec->kdf_iterations = 1024u;
            out_spec->defense_lock_threshold = 100u;
            return QUENTRA_OK;
        default:
            return QUENTRA_ERR_UNSUPPORTED_PROF;
    }
}

quentra_status_t quentra_vault_seal_entry(
    quentra_target_t  target,
    const uint8_t    *passphrase,
    size_t            passphrase_len,
    const uint8_t    *vault_domain,
    size_t            vault_domain_len,
    const uint8_t    *secret_payload,
    size_t            secret_payload_len,
    uint8_t          *out_packet,
    size_t            out_packet_cap,
    size_t           *out_packet_len
) {
    quentra_vault_profile_spec_t spec;
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t nonce[QUENTRA_NONCE_LEN];
    uint8_t derived_key[QUENTRA_MASTER_KEY_LEN];
    quentra_ctx_t *ctx = NULL;
    quentra_status_t st;

    if (out_packet == NULL || out_packet_len == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (passphrase_len > 0u && passphrase == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (vault_domain_len > 0u && vault_domain == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (secret_payload_len > 0u && secret_payload == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    st = quentra_vault_get_spec(target, &spec);
    if (st != QUENTRA_OK) {
        return st;
    }

    st = quentra_csprng_bytes(salt, sizeof(salt));
    if (st != QUENTRA_OK) {
        return st;
    }
    st = quentra_csprng_bytes(nonce, sizeof(nonce));
    if (st != QUENTRA_OK) {
        quentra_secure_zero(salt, sizeof(salt));
        return st;
    }

    st = quentra_keygen_derive_from_secret(
        passphrase,
        passphrase_len,
        salt,
        vault_domain,
        vault_domain_len,
        spec.kdf_iterations,
        derived_key
    );
    if (st != QUENTRA_OK) {
        quentra_secure_zero(salt, sizeof(salt));
        quentra_secure_zero(nonce, sizeof(nonce));
        return st;
    }

    st = quentra_ctx_create(spec.crypto_profile, derived_key, sizeof(derived_key), &ctx);
    quentra_secure_zero(derived_key, sizeof(derived_key));
    if (st != QUENTRA_OK) {
        quentra_secure_zero(salt, sizeof(salt));
        quentra_secure_zero(nonce, sizeof(nonce));
        return st;
    }

    st = quentra_ctx_seal(
        ctx,
        salt,
        nonce,
        vault_domain,
        vault_domain_len,
        secret_payload,
        secret_payload_len,
        out_packet,
        out_packet_cap,
        out_packet_len
    );

    quentra_ctx_destroy(ctx);
    quentra_secure_zero(salt, sizeof(salt));
    quentra_secure_zero(nonce, sizeof(nonce));

    return st;
}

quentra_status_t quentra_vault_open_entry(
    quentra_target_t             target,
    const uint8_t               *passphrase,
    size_t                       passphrase_len,
    const uint8_t               *vault_domain,
    size_t                       vault_domain_len,
    const uint8_t               *packet,
    size_t                       packet_len,
    const quentra_orbital_ctx_t *orb_ctx,
    uint64_t                     key_created_ms,
    uint64_t                     now_ms,
    quentra_defense_t           *def,
    uint8_t                     *out_secret,
    size_t                       out_secret_cap,
    size_t                      *out_secret_len
) {
    quentra_vault_profile_spec_t spec;
    quentra_packet_view_t view;
    uint8_t derived_key[QUENTRA_MASTER_KEY_LEN];
    quentra_defense_level_t def_lvl = QUENTRA_DEFENSE_NORMAL;
    quentra_status_t st;

    if (packet == NULL || orb_ctx == NULL || out_secret_len == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (passphrase_len > 0u && passphrase == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (vault_domain_len > 0u && vault_domain == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    if (def != NULL) {
        st = quentra_defense_status(def, &def_lvl, NULL);
        if (st != QUENTRA_OK) {
            return st;
        }
        if (def_lvl == QUENTRA_DEFENSE_LOCKED) {
            return QUENTRA_ERR_DEFENSE_LOCKED;
        }
    }

    st = quentra_vault_get_spec(target, &spec);
    if (st != QUENTRA_OK) {
        return st;
    }

    st = quentra_envelope_decode(packet, packet_len, &view);
    if (st != QUENTRA_OK) {
        if (def != NULL) {
            (void)quentra_defense_record_event(def, st, 0ULL, NULL, NULL);
        }
        return st;
    }

    st = quentra_keygen_derive_from_secret(
        passphrase,
        passphrase_len,
        view.header.salt,
        vault_domain,
        vault_domain_len,
        spec.kdf_iterations,
        derived_key
    );
    if (st != QUENTRA_OK) {
        return st;
    }

    st = quentra_orbital_open_with_ttl(
        spec.crypto_profile,
        derived_key,
        orb_ctx,
        key_created_ms,
        now_ms,
        packet,
        packet_len,
        vault_domain,
        vault_domain_len,
        def,
        out_secret,
        out_secret_cap,
        out_secret_len
    );
    quentra_secure_zero(derived_key, sizeof(derived_key));

    return st;
}
