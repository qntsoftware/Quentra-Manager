#include "quentra_abi.h"

#include <stdlib.h>
#include <string.h>

int quentra_audit_is_zeroed(const void *ptr, size_t len) {
    const volatile uint8_t *p = (const volatile uint8_t *)ptr;
    uint8_t acc = 0u;
    size_t i;

    if (ptr == NULL && len > 0u) {
        return -1;
    }

    for (i = 0u; i < len; ++i) {
        acc |= p[i];
    }

    return (int)(1u - ((uint32_t)(acc | (uint8_t)(0u - acc)) >> 7));
}

quentra_status_t quentra_audit_ct_memcmp_matrix(void) {
    uint8_t a[32];
    uint8_t b[32];
    size_t i;

    for (i = 0u; i < 32u; ++i) {
        a[i] = (uint8_t)(0x10u + i);
        b[i] = a[i];
    }

    if (quentra_ct_memcmp(a, b, 32u) != 0) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_ct_memcmp(a, b, 0u) != 0) {
        return QUENTRA_ERR_INTERNAL;
    }

    b[0] = (uint8_t)(b[0] + 1u);
    if (quentra_ct_memcmp(a, b, 32u) == 0) {
        return QUENTRA_ERR_INTERNAL;
    }
    b[0] = a[0];

    b[15] = (uint8_t)(b[15] + 1u);
    if (quentra_ct_memcmp(a, b, 32u) == 0) {
        return QUENTRA_ERR_INTERNAL;
    }
    b[15] = a[15];

    b[31] = (uint8_t)(b[31] + 1u);
    if (quentra_ct_memcmp(a, b, 32u) == 0) {
        return QUENTRA_ERR_INTERNAL;
    }

    return QUENTRA_OK;
}

quentra_status_t quentra_audit_zeroize_roundtrip(size_t len) {
    uint8_t *buf;
    int zeroed;

    if (len == 0u || len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        return QUENTRA_ERR_INTERNAL;
    }

    memset(buf, 0xA5, len);
    if (quentra_audit_is_zeroed(buf, len) != 0) {
        free(buf);
        return QUENTRA_ERR_INTERNAL;
    }

    quentra_secure_zero(buf, len);
    zeroed = quentra_audit_is_zeroed(buf, len);
    free(buf);

    return (zeroed == 1) ? QUENTRA_OK : QUENTRA_ERR_INTERNAL;
}

quentra_status_t quentra_audit_orbital_ttl_bounds(void) {
    uint8_t key[QUENTRA_MASTER_KEY_LEN];
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t nonce[QUENTRA_NONCE_LEN];
    uint8_t out_key[QUENTRA_MASTER_KEY_LEN];
    quentra_orbital_ctx_t ctx;
    quentra_orbital_key_t orb;
    size_t i;

    for (i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) key[i] = (uint8_t)(0x21u + i);
    for (i = 0u; i < QUENTRA_SALT_LEN; ++i) salt[i] = (uint8_t)(0x41u + i);
    for (i = 0u; i < QUENTRA_NONCE_LEN; ++i) nonce[i] = (uint8_t)(0x61u + i);

    memset(&ctx, 0, sizeof(ctx));
    ctx.platform_tag = 0xCAFEBABE12345678ULL;
    ctx.os_class = (uint32_t)quentra_detect_os_class();
    ctx.target = (uint32_t)QUENTRA_TARGET_DESKTOP;
    ctx.domain_id = 0x1001ULL;
    ctx.window_step = 1ULL;
    ctx.ttl_ms = 1000ULL;

    if (quentra_orbital_derive_transient(key, salt, nonce, &ctx, 10000ULL, &orb) != QUENTRA_OK) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_orbital_resolve(&orb, 10000ULL, 0, out_key) != QUENTRA_OK ||
        quentra_ct_memcmp(out_key, key, QUENTRA_MASTER_KEY_LEN) != 0) {
        quentra_orbital_wipe(&orb);
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_orbital_resolve(&orb, 11000ULL, 0, out_key) != QUENTRA_OK ||
        quentra_ct_memcmp(out_key, key, QUENTRA_MASTER_KEY_LEN) != 0) {
        quentra_orbital_wipe(&orb);
        return QUENTRA_ERR_INTERNAL;
    }

    if (quentra_orbital_resolve(&orb, 11001ULL, 0, out_key) != QUENTRA_ERR_ORBITAL_EXPIRED) {
        quentra_orbital_wipe(&orb);
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_audit_is_zeroed(&orb, sizeof(orb)) != 1 ||
        quentra_audit_is_zeroed(out_key, sizeof(out_key)) != 1) {
        return QUENTRA_ERR_INTERNAL;
    }

    if (quentra_orbital_derive_transient(key, salt, nonce, &ctx, 10000ULL, &orb) != QUENTRA_OK) {
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_orbital_resolve(&orb, 9999ULL, 0, out_key) != QUENTRA_ERR_ORBITAL_EXPIRED) {
        quentra_orbital_wipe(&orb);
        return QUENTRA_ERR_INTERNAL;
    }
    if (quentra_audit_is_zeroed(&orb, sizeof(orb)) != 1) {
        return QUENTRA_ERR_INTERNAL;
    }

    quentra_secure_zero(key, sizeof(key));
    quentra_secure_zero(salt, sizeof(salt));
    quentra_secure_zero(nonce, sizeof(nonce));
    return QUENTRA_OK;
}

quentra_status_t quentra_audit_canary_untouched(
    const uint8_t *buf,
    size_t         len,
    uint8_t        canary_byte
) {
    uint8_t diff = 0u;
    size_t i;

    if (buf == NULL && len > 0u) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    for (i = 0u; i < len; ++i) {
        uint8_t a = buf[i];
        uint8_t d1 = (uint8_t)(a - canary_byte);
        uint8_t d2 = (uint8_t)(canary_byte - a);
        diff |= (uint8_t)(d1 | d2);
    }

    return (diff == 0u) ? QUENTRA_OK : QUENTRA_ERR_INTERNAL;
}
