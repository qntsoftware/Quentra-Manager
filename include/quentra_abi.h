#ifndef QUENTRA_ABI_H
#define QUENTRA_ABI_H

#include "quentra_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__EMSCRIPTEN__) || defined(__wasm__)
#define QUENTRA_EXPORT __attribute__((visibility("default")))
#else
#define QUENTRA_EXPORT
#endif

QUENTRA_EXPORT void quentra_secure_zero(void *ptr, size_t len);

QUENTRA_EXPORT int quentra_ct_memcmp(const void *a, const void *b, size_t len);

QUENTRA_EXPORT size_t quentra_packet_required_size(uint64_t ciphertext_len);

QUENTRA_EXPORT quentra_status_t quentra_envelope_encode(
    const quentra_header_t *hdr,
    const uint8_t          *ciphertext,
    const uint8_t          *tag,
    uint8_t                *out_packet,
    size_t                  out_packet_cap,
    size_t                 *out_written_len
);

QUENTRA_EXPORT quentra_status_t quentra_envelope_decode(
    const uint8_t         *packet,
    size_t                 packet_len,
    quentra_packet_view_t *out_view
);

QUENTRA_EXPORT uint32_t quentra_asm_capabilities(void);

QUENTRA_EXPORT void quentra_asm_permute_block(
    uint64_t       state[QUENTRA_BLOCK_WORDS],
    const uint64_t round_keys[QUENTRA_BLOCK_WORDS],
    uint32_t       rounds
);

QUENTRA_EXPORT void quentra_asm_diffuse_mix(
    uint64_t       dst[QUENTRA_BLOCK_WORDS],
    const uint64_t src[QUENTRA_BLOCK_WORDS]
);

QUENTRA_EXPORT void quentra_lane_weave_round(
    uint64_t state[QUENTRA_BLOCK_WORDS],
    uint64_t salt_lane,
    uint64_t epoch_lane
);

QUENTRA_EXPORT void quentra_lane_unweave_fold(
    uint64_t       state[QUENTRA_BLOCK_WORDS],
    const uint64_t peer[QUENTRA_BLOCK_WORDS]
);

QUENTRA_EXPORT void quentra_domain_bind_keys(
    const uint8_t     master_key[QUENTRA_MASTER_KEY_LEN],
    quentra_profile_t profile,
    const uint8_t    *salt,
    const uint8_t    *nonce,
    uint16_t          flags,
    uint64_t          epoch,
    const uint8_t    *aad,
    size_t            aad_len,
    uint32_t          rounds,
    uint64_t          out_enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t          out_mac_key[QUENTRA_BLOCK_WORDS]
);

QUENTRA_EXPORT void quentra_domain_bind_epoch(
    quentra_profile_t profile,
    const uint8_t     salt[QUENTRA_SALT_LEN],
    const uint8_t     base_nonce[QUENTRA_NONCE_LEN],
    uint64_t          epoch,
    uint64_t          chunk_index,
    uint32_t          rounds,
    uint64_t          enc_key[QUENTRA_BLOCK_WORDS],
    uint64_t          mac_key[QUENTRA_BLOCK_WORDS]
);

QUENTRA_EXPORT void quentra_tag_chain_init(
    quentra_tag_chain_t *chain,
    const uint64_t       mac_key[QUENTRA_BLOCK_WORDS],
    uint64_t             domain_tag,
    uint32_t             rounds
);

QUENTRA_EXPORT void quentra_tag_chain_absorb(
    quentra_tag_chain_t *chain,
    uint64_t             section_domain,
    const uint8_t       *data,
    size_t               len
);

QUENTRA_EXPORT void quentra_tag_chain_finalize(
    quentra_tag_chain_t *chain,
    uint64_t             meta0,
    uint64_t             meta1,
    uint64_t             meta2,
    uint8_t              out_tag[QUENTRA_TAG_LEN]
);

QUENTRA_EXPORT quentra_status_t quentra_tag_chain_verify(
    quentra_tag_chain_t *chain,
    uint64_t             meta0,
    uint64_t             meta1,
    uint64_t             meta2,
    const uint8_t        expected_tag[QUENTRA_TAG_LEN]
);

typedef struct quentra_ctx_s quentra_ctx_t;
typedef struct quentra_stream_s quentra_stream_t;

QUENTRA_EXPORT quentra_status_t quentra_ctx_create(
    quentra_profile_t profile,
    const uint8_t    *master_key,
    size_t            master_key_len,
    quentra_ctx_t   **out_ctx
);

QUENTRA_EXPORT quentra_status_t quentra_ctx_seal(
    quentra_ctx_t *ctx,
    const uint8_t *salt,
    const uint8_t *nonce,
    const uint8_t *aad,
    size_t         aad_len,
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *out_packet,
    size_t         out_packet_cap,
    size_t        *out_packet_len
);

QUENTRA_EXPORT quentra_status_t quentra_ctx_open(
    quentra_ctx_t *ctx,
    const uint8_t *packet,
    size_t         packet_len,
    const uint8_t *aad,
    size_t         aad_len,
    uint8_t       *out_plaintext,
    size_t         out_plaintext_cap,
    size_t        *out_plaintext_len
);

QUENTRA_EXPORT void quentra_ctx_destroy(quentra_ctx_t *ctx);

QUENTRA_EXPORT quentra_status_t quentra_stream_create(
    quentra_ctx_t     *ctx,
    const uint8_t     *salt,
    const uint8_t     *base_nonce,
    uint64_t           epoch_interval,
    int                is_encrypt,
    quentra_stream_t **out_stream
);

QUENTRA_EXPORT quentra_status_t quentra_stream_push_chunk(
    quentra_stream_t *stream,
    const uint8_t    *aad,
    size_t            aad_len,
    const uint8_t    *plaintext,
    size_t            plaintext_len,
    int               is_final,
    uint8_t          *out_packet,
    size_t            out_packet_cap,
    size_t           *out_packet_len
);

QUENTRA_EXPORT quentra_status_t quentra_stream_pull_chunk(
    quentra_stream_t *stream,
    const uint8_t    *packet,
    size_t            packet_len,
    const uint8_t    *aad,
    size_t            aad_len,
    uint8_t          *out_plaintext,
    size_t            out_plaintext_cap,
    size_t           *out_plaintext_len,
    int              *out_is_final
);

QUENTRA_EXPORT quentra_status_t quentra_stream_finish(quentra_stream_t *stream);

QUENTRA_EXPORT quentra_status_t quentra_stream_epoch(
    const quentra_stream_t *stream,
    uint64_t               *out_epoch
);

QUENTRA_EXPORT void quentra_stream_destroy(quentra_stream_t *stream);

QUENTRA_EXPORT uint8_t *quentra_wasm_alloc(size_t size);

QUENTRA_EXPORT void quentra_wasm_free(uint8_t *ptr, size_t size);

QUENTRA_EXPORT quentra_status_t quentra_wasm_seal_with_entropy(
    quentra_ctx_t *ctx,
    const uint8_t *entropy_56b,
    const uint8_t *aad,
    size_t         aad_len,
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *out_packet,
    size_t         out_packet_cap,
    size_t        *out_packet_len
);

QUENTRA_EXPORT quentra_status_t quentra_wasm_stream_create_with_entropy(
    quentra_ctx_t     *ctx,
    const uint8_t     *entropy_56b,
    uint64_t           epoch_interval,
    quentra_stream_t **out_stream
);

QUENTRA_EXPORT quentra_status_t quentra_csprng_bytes(
    uint8_t *out,
    size_t   len
);

QUENTRA_EXPORT quentra_status_t quentra_keygen_random_bundle(
    uint8_t out_master_key[QUENTRA_MASTER_KEY_LEN],
    uint8_t out_salt[QUENTRA_SALT_LEN],
    uint8_t out_nonce[QUENTRA_NONCE_LEN]
);

QUENTRA_EXPORT quentra_status_t quentra_keygen_derive_from_secret(
    const uint8_t *secret,
    size_t         secret_len,
    const uint8_t  salt[QUENTRA_SALT_LEN],
    const uint8_t *domain,
    size_t         domain_len,
    uint32_t       iterations,
    uint8_t        out_key[QUENTRA_MASTER_KEY_LEN]
);

typedef struct quentra_defense_s quentra_defense_t;

QUENTRA_EXPORT quentra_status_t quentra_defense_create(
    uint32_t            lock_threshold,
    quentra_defense_t **out_def
);

QUENTRA_EXPORT quentra_status_t quentra_defense_record_event(
    quentra_defense_t       *def,
    quentra_status_t         event_status,
    uint64_t                 timing_jitter_ms,
    quentra_defense_level_t *out_level,
    uint32_t                *out_backoff_ms
);

QUENTRA_EXPORT quentra_status_t quentra_defense_status(
    const quentra_defense_t *def,
    quentra_defense_level_t *out_level,
    uint32_t                *out_score
);

QUENTRA_EXPORT void quentra_defense_reset(quentra_defense_t *def);

QUENTRA_EXPORT quentra_status_t quentra_defense_recover_with_token(
    quentra_defense_t *def,
    const uint8_t     *token,
    size_t             token_len,
    const uint8_t     *expected_token,
    size_t             expected_len
);

QUENTRA_EXPORT void quentra_defense_destroy(quentra_defense_t *def);

QUENTRA_EXPORT quentra_status_t quentra_orbital_derive_transient(
    const uint8_t                base_key[QUENTRA_MASTER_KEY_LEN],
    const uint8_t                salt[QUENTRA_SALT_LEN],
    const uint8_t                nonce[QUENTRA_NONCE_LEN],
    const quentra_orbital_ctx_t *orb_ctx,
    uint64_t                     now_ms,
    quentra_orbital_key_t       *out_orb_key
);

QUENTRA_EXPORT quentra_status_t quentra_orbital_resolve(
    quentra_orbital_key_t *orb_key,
    uint64_t               now_ms,
    int                    consume_on_use,
    uint8_t                out_key[QUENTRA_MASTER_KEY_LEN]
);

QUENTRA_EXPORT void quentra_orbital_wipe(quentra_orbital_key_t *orb_key);

QUENTRA_EXPORT quentra_status_t quentra_orbital_open_with_ttl(
    quentra_profile_t            profile,
    const uint8_t                base_key[QUENTRA_MASTER_KEY_LEN],
    const quentra_orbital_ctx_t *orb_ctx,
    uint64_t                     key_created_ms,
    uint64_t                     now_ms,
    const uint8_t               *packet,
    size_t                       packet_len,
    const uint8_t               *aad,
    size_t                       aad_len,
    quentra_defense_t           *def,
    uint8_t                     *out_plaintext,
    size_t                       out_plaintext_cap,
    size_t                      *out_plaintext_len
);

QUENTRA_EXPORT quentra_os_class_t quentra_detect_os_class(void);

QUENTRA_EXPORT quentra_status_t quentra_vault_get_spec(
    quentra_target_t              target,
    quentra_vault_profile_spec_t *out_spec
);

QUENTRA_EXPORT quentra_status_t quentra_vault_seal_entry(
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
);

QUENTRA_EXPORT quentra_status_t quentra_vault_open_entry(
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
);

typedef struct quentra_e2ee_s quentra_e2ee_t;

QUENTRA_EXPORT quentra_status_t quentra_e2ee_create(
    quentra_profile_t  profile,
    const uint8_t     *shared_secret,
    size_t             shared_secret_len,
    const uint8_t      session_salt[QUENTRA_SALT_LEN],
    uint64_t           session_id,
    uint64_t           local_id,
    uint64_t           peer_id,
    uint64_t           epoch_interval,
    uint64_t           max_clock_skew_ms,
    quentra_e2ee_t   **out_e2ee
);

QUENTRA_EXPORT quentra_status_t quentra_e2ee_seal(
    quentra_e2ee_t *e2ee,
    const uint8_t  *aad,
    size_t          aad_len,
    uint64_t        now_ms,
    const uint8_t  *plaintext,
    size_t          plaintext_len,
    uint8_t        *out_wire,
    size_t          out_wire_cap,
    size_t         *out_wire_len
);

QUENTRA_EXPORT quentra_status_t quentra_e2ee_open(
    quentra_e2ee_t    *e2ee,
    const uint8_t     *wire,
    size_t             wire_len,
    const uint8_t     *aad,
    size_t             aad_len,
    uint64_t           now_ms,
    quentra_defense_t *def,
    uint8_t           *out_plaintext,
    size_t             out_plaintext_cap,
    size_t            *out_plaintext_len
);

QUENTRA_EXPORT quentra_status_t quentra_e2ee_epochs(
    const quentra_e2ee_t *e2ee,
    uint64_t             *out_send_epoch,
    uint64_t             *out_recv_epoch
);

QUENTRA_EXPORT void quentra_e2ee_destroy(quentra_e2ee_t *e2ee);

typedef struct quentra_unified_mesh_s quentra_unified_mesh_t;

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_create(
    quentra_profile_t        profile,
    const uint8_t           *shared_secret,
    size_t                   shared_secret_len,
    const uint8_t            session_salt[QUENTRA_SALT_LEN],
    uint64_t                 session_id,
    uint64_t                 local_id,
    uint64_t                 peer_id,
    uint64_t                 local_platform_tag,
    quentra_os_class_t       local_os_class,
    uint32_t                 stream_window_bytes,
    uint64_t                 epoch_interval,
    uint64_t                 max_clock_skew_ms,
    uint32_t                 defense_lock_threshold,
    quentra_unified_mesh_t **out_mesh
);

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_seal(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    const uint8_t          *plaintext,
    size_t                  plaintext_len,
    uint8_t                *out_wire,
    size_t                  out_wire_cap,
    size_t                 *out_wire_len
);

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_open(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *wire,
    size_t                  wire_len,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    uint8_t                *out_plaintext,
    size_t                  out_plaintext_cap,
    size_t                 *out_plaintext_len
);

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_stream_push(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *aad,
    size_t                  aad_len,
    const uint8_t          *plaintext,
    size_t                  plaintext_len,
    int                     is_final,
    uint8_t                *out_packet,
    size_t                  out_packet_cap,
    size_t                 *out_packet_len
);

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_stream_pull(
    quentra_unified_mesh_t *mesh,
    const uint8_t          *packet,
    size_t                  packet_len,
    const uint8_t          *aad,
    size_t                  aad_len,
    uint64_t                now_ms,
    uint8_t                *out_plaintext,
    size_t                  out_plaintext_cap,
    size_t                 *out_plaintext_len,
    int                    *out_is_final
);

QUENTRA_EXPORT quentra_status_t quentra_unified_mesh_status(
    const quentra_unified_mesh_t *mesh,
    quentra_defense_level_t      *out_level,
    uint32_t                     *out_score,
    uint64_t                     *out_send_epoch,
    uint64_t                     *out_recv_epoch,
    uint32_t                     *out_local_planets,
    uint32_t                     *out_local_repr_len,
    uint32_t                     *out_window_bytes
);

QUENTRA_EXPORT void quentra_unified_mesh_destroy(quentra_unified_mesh_t *mesh);

QUENTRA_EXPORT int quentra_audit_is_zeroed(
    const void *ptr,
    size_t      len
);

QUENTRA_EXPORT quentra_status_t quentra_audit_ct_memcmp_matrix(void);

QUENTRA_EXPORT quentra_status_t quentra_audit_zeroize_roundtrip(size_t len);

QUENTRA_EXPORT quentra_status_t quentra_audit_orbital_ttl_bounds(void);

QUENTRA_EXPORT quentra_status_t quentra_audit_canary_untouched(
    const uint8_t *buf,
    size_t         len,
    uint8_t        canary_byte
);

#ifdef __cplusplus
}
#endif

#endif
