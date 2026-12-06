#ifndef QUENTRA_TYPES_H
#define QUENTRA_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QUENTRA_MAGIC_0 0x51u
#define QUENTRA_MAGIC_1 0x54u
#define QUENTRA_MAGIC_2 0x52u
#define QUENTRA_MAGIC_3 0x31u

#define QUENTRA_PROTOCOL_VERSION 0x01u

#define QUENTRA_MAGIC_LEN      4u
#define QUENTRA_VERSION_LEN    1u
#define QUENTRA_PROFILE_LEN    1u
#define QUENTRA_FLAGS_LEN      2u
#define QUENTRA_SALT_LEN       32u
#define QUENTRA_NONCE_LEN      24u
#define QUENTRA_CT_LEN_FIELD   8u
#define QUENTRA_TAG_LEN        32u

#define QUENTRA_HEADER_LEN \
    (QUENTRA_MAGIC_LEN + QUENTRA_VERSION_LEN + QUENTRA_PROFILE_LEN + \
     QUENTRA_FLAGS_LEN + QUENTRA_SALT_LEN + QUENTRA_NONCE_LEN + QUENTRA_CT_LEN_FIELD)

#define QUENTRA_MIN_PACKET_LEN (QUENTRA_HEADER_LEN + QUENTRA_TAG_LEN)

#define QUENTRA_MAX_CIPHERTEXT_LEN (64ULL * 1024ULL * 1024ULL)

#define QUENTRA_MASTER_KEY_LEN 32u
#define QUENTRA_WIDE_KEY_LEN   64u
#define QUENTRA_SUBKEY_LEN     32u
#define QUENTRA_BLOCK_BYTES    64u
#define QUENTRA_BLOCK_WORDS    8u
#define QUENTRA_WIDE_STATE_WORDS 16u
#define QUENTRA_WIDE_CHUNK_64K   (64u * 1024u)
#define QUENTRA_WIDE_CHUNK_1M    (1024u * 1024u)
#define QUENTRA_DEFAULT_EPOCH_INTERVAL 64ULL

#define QUENTRA_FLAG_NONE         0x0000u
#define QUENTRA_FLAG_HAS_AAD      0x0001u
#define QUENTRA_FLAG_STREAM_CHUNK 0x0002u
#define QUENTRA_FLAG_STREAM_FINAL 0x0004u
#define QUENTRA_FLAGS_KNOWN       (QUENTRA_FLAG_HAS_AAD | QUENTRA_FLAG_STREAM_CHUNK | QUENTRA_FLAG_STREAM_FINAL)

typedef enum quentra_profile_e {
    QUENTRA_PROFILE_INVALID             = 0x00,
    QUENTRA_PROFILE_HYBRID_EXPERIMENTAL = 0x01,
    QUENTRA_PROFILE_PQ_STANDARD         = 0x02,
    QUENTRA_PROFILE_WASM_LIGHT          = 0x03
} quentra_profile_t;

typedef enum quentra_status_e {
    QUENTRA_OK                    = 0,
    QUENTRA_ERR_INVALID_ARG       = -1,
    QUENTRA_ERR_BUFFER_TOO_SMALL  = -2,
    QUENTRA_ERR_INVALID_MAGIC     = -3,
    QUENTRA_ERR_UNSUPPORTED_VER   = -4,
    QUENTRA_ERR_UNSUPPORTED_PROF  = -5,
    QUENTRA_ERR_INVALID_FLAGS     = -6,
    QUENTRA_ERR_TRUNCATED_PACKET  = -7,
    QUENTRA_ERR_OVERFLOW          = -8,
    QUENTRA_ERR_AUTH_FAILED       = -9,
    QUENTRA_ERR_NONCE_REUSE       = -10,
    QUENTRA_ERR_STATE_INVALID     = -11,
    QUENTRA_ERR_RNG_FAILED        = -12,
    QUENTRA_ERR_STREAM_FINALIZED  = -13,
    QUENTRA_ERR_STREAM_SEQUENCE   = -14,
    QUENTRA_ERR_STREAM_TRUNCATED  = -15,
    QUENTRA_ERR_ORBITAL_EXPIRED   = -16,
    QUENTRA_ERR_DEFENSE_LOCKED    = -17,
    QUENTRA_ERR_INTERNAL          = -99
} quentra_status_t;

#define QUENTRA_ORBITAL_MAX_PLANETS    8u
#define QUENTRA_ORBITAL_MAX_REPR_BYTES 96u
#define QUENTRA_ORBITAL_DEFAULT_TTL_MS 1000ULL
#define QUENTRA_E2EE_WIRE_OVERHEAD     16u
#define QUENTRA_E2EE_DEFAULT_SKEW_MS   30000ULL

typedef enum quentra_target_e {
    QUENTRA_TARGET_DESKTOP        = 0x01,
    QUENTRA_TARGET_SERVER         = 0x02,
    QUENTRA_TARGET_MOBILE         = 0x03,
    QUENTRA_TARGET_WEB_WASM       = 0x04,
    QUENTRA_TARGET_PASSWORD_VAULT = 0x05,
    QUENTRA_TARGET_APP_STATE      = 0x06
} quentra_target_t;

typedef enum quentra_os_class_e {
    QUENTRA_OS_WINDOWS  = 0x01,
    QUENTRA_OS_LINUX    = 0x02,
    QUENTRA_OS_MACOS    = 0x03,
    QUENTRA_OS_ANDROID  = 0x04,
    QUENTRA_OS_WASM     = 0x05,
    QUENTRA_OS_EMBEDDED = 0x06
} quentra_os_class_t;

typedef enum quentra_defense_level_e {
    QUENTRA_DEFENSE_NORMAL   = 0,
    QUENTRA_DEFENSE_ELEVATED = 1,
    QUENTRA_DEFENSE_ROTATE   = 2,
    QUENTRA_DEFENSE_LOCKED   = 3
} quentra_defense_level_t;

typedef struct quentra_orbital_ctx_s {
    uint64_t platform_tag;
    uint32_t os_class;
    uint32_t target;
    uint64_t domain_id;
    uint64_t window_step;
    uint64_t ttl_ms;
} quentra_orbital_ctx_t;

typedef struct quentra_orbital_key_s {
    uint32_t planet_count;
    uint32_t repr_len;
    uint64_t orbits[QUENTRA_ORBITAL_MAX_PLANETS];
    uint64_t phase_coeffs[QUENTRA_ORBITAL_MAX_PLANETS];
    uint8_t  device_repr[QUENTRA_ORBITAL_MAX_REPR_BYTES];
    uint8_t  transient_key[QUENTRA_MASTER_KEY_LEN];
    uint64_t created_ms;
    uint64_t expires_ms;
    uint32_t active;
    uint32_t reserved;
} quentra_orbital_key_t;

typedef struct quentra_vault_profile_spec_s {
    quentra_target_t  target;
    quentra_profile_t crypto_profile;
    uint64_t          epoch_interval;
    uint32_t          chunk_size;
    uint32_t          kdf_iterations;
    uint64_t          orbital_ttl_ms;
    uint32_t          defense_lock_threshold;
    uint32_t          reserved;
} quentra_vault_profile_spec_t;

typedef struct quentra_header_s {
    uint8_t  magic[QUENTRA_MAGIC_LEN];
    uint8_t  version;
    uint8_t  profile;
    uint16_t flags;
    uint8_t  salt[QUENTRA_SALT_LEN];
    uint8_t  nonce[QUENTRA_NONCE_LEN];
    uint64_t ciphertext_len;
} quentra_header_t;

typedef struct quentra_packet_view_s {
    quentra_header_t header;
    const uint8_t   *ciphertext;
    const uint8_t   *tag;
    size_t           total_packet_len;
} quentra_packet_view_t;

typedef struct quentra_tag_chain_s {
    uint64_t state[QUENTRA_BLOCK_WORDS];
    uint64_t mac_key[QUENTRA_BLOCK_WORDS];
    uint64_t absorbed_bytes;
    uint32_t rounds;
    uint32_t reserved;
} quentra_tag_chain_t;

typedef enum quentra_cpu_caps_e {
    QUENTRA_CAP_NONE      = 0u,
    QUENTRA_CAP_X86_AVX2  = (1u << 0),
    QUENTRA_CAP_X86_AES   = (1u << 1),
    QUENTRA_CAP_ARM_NEON  = (1u << 2),
    QUENTRA_CAP_WASM_SIMD = (1u << 3)
} quentra_cpu_caps_t;

#ifdef __cplusplus
}
#endif

#endif
