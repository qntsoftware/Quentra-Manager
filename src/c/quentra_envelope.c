#include "quentra_abi.h"

#include <string.h>

static void write_u16_be(uint8_t *dst, uint16_t val) {
    dst[0] = (uint8_t)((val >> 8) & 0xFFu);
    dst[1] = (uint8_t)(val & 0xFFu);
}

static uint16_t read_u16_be(const uint8_t *src) {
    return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

static void write_u64_be(uint8_t *dst, uint64_t val) {
    dst[0] = (uint8_t)((val >> 56) & 0xFFu);
    dst[1] = (uint8_t)((val >> 48) & 0xFFu);
    dst[2] = (uint8_t)((val >> 40) & 0xFFu);
    dst[3] = (uint8_t)((val >> 32) & 0xFFu);
    dst[4] = (uint8_t)((val >> 24) & 0xFFu);
    dst[5] = (uint8_t)((val >> 16) & 0xFFu);
    dst[6] = (uint8_t)((val >> 8)  & 0xFFu);
    dst[7] = (uint8_t)(val & 0xFFu);
}

static uint64_t read_u64_be(const uint8_t *src) {
    return ((uint64_t)src[0] << 56) |
           ((uint64_t)src[1] << 48) |
           ((uint64_t)src[2] << 40) |
           ((uint64_t)src[3] << 32) |
           ((uint64_t)src[4] << 24) |
           ((uint64_t)src[5] << 16) |
           ((uint64_t)src[6] << 8)  |
           ((uint64_t)src[7]);
}

static int is_valid_profile(uint8_t profile) {
    return (profile == (uint8_t)QUENTRA_PROFILE_HYBRID_EXPERIMENTAL) ||
           (profile == (uint8_t)QUENTRA_PROFILE_PQ_STANDARD) ||
           (profile == (uint8_t)QUENTRA_PROFILE_WASM_LIGHT);
}

void quentra_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p;
    if (ptr == NULL || len == 0u) {
        return;
    }
    p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

int quentra_ct_memcmp(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    size_t i;

    if (a == NULL || b == NULL) {
        return -1;
    }

    for (i = 0u; i < len; ++i) {
        uint8_t va = pa[i];
        uint8_t vb = pb[i];
        uint8_t d1 = (uint8_t)(va - vb);
        uint8_t d2 = (uint8_t)(vb - va);
        diff |= (uint8_t)(d1 | d2);
    }

    return (int)((diff | (uint8_t)(0u - diff)) >> 7);
}

size_t quentra_packet_required_size(uint64_t ciphertext_len) {
    if (ciphertext_len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return 0u;
    }
    return (size_t)QUENTRA_MIN_PACKET_LEN + (size_t)ciphertext_len;
}

quentra_status_t quentra_envelope_encode(
    const quentra_header_t *hdr,
    const uint8_t          *ciphertext,
    const uint8_t          *tag,
    uint8_t                *out_packet,
    size_t                  out_packet_cap,
    size_t                 *out_written_len
) {
    size_t required;
    size_t offset = 0u;

    if (hdr == NULL || tag == NULL || out_packet == NULL || out_written_len == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (hdr->ciphertext_len > 0u && ciphertext == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (hdr->version != QUENTRA_PROTOCOL_VERSION) {
        return QUENTRA_ERR_UNSUPPORTED_VER;
    }
    if (!is_valid_profile(hdr->profile)) {
        return QUENTRA_ERR_UNSUPPORTED_PROF;
    }
    if (((unsigned int)hdr->flags & ~((unsigned int)QUENTRA_FLAGS_KNOWN)) != 0u) {
        return QUENTRA_ERR_INVALID_FLAGS;
    }
    if (hdr->ciphertext_len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return QUENTRA_ERR_OVERFLOW;
    }

    required = quentra_packet_required_size(hdr->ciphertext_len);
    if (required == 0u || out_packet_cap < required) {
        return QUENTRA_ERR_BUFFER_TOO_SMALL;
    }

    out_packet[offset++] = QUENTRA_MAGIC_0;
    out_packet[offset++] = QUENTRA_MAGIC_1;
    out_packet[offset++] = QUENTRA_MAGIC_2;
    out_packet[offset++] = QUENTRA_MAGIC_3;

    out_packet[offset++] = hdr->version;
    out_packet[offset++] = hdr->profile;
    write_u16_be(out_packet + offset, hdr->flags);
    offset += QUENTRA_FLAGS_LEN;

    memcpy(out_packet + offset, hdr->salt, QUENTRA_SALT_LEN);
    offset += QUENTRA_SALT_LEN;
    memcpy(out_packet + offset, hdr->nonce, QUENTRA_NONCE_LEN);
    offset += QUENTRA_NONCE_LEN;

    write_u64_be(out_packet + offset, hdr->ciphertext_len);
    offset += QUENTRA_CT_LEN_FIELD;

    if (hdr->ciphertext_len > 0u) {
        memcpy(out_packet + offset, ciphertext, (size_t)hdr->ciphertext_len);
        offset += (size_t)hdr->ciphertext_len;
    }

    memcpy(out_packet + offset, tag, QUENTRA_TAG_LEN);
    offset += QUENTRA_TAG_LEN;

    *out_written_len = offset;
    return QUENTRA_OK;
}

quentra_status_t quentra_envelope_decode(
    const uint8_t         *packet,
    size_t                 packet_len,
    quentra_packet_view_t *out_view
) {
    size_t offset = 0u;
    uint64_t ct_len = 0u;
    size_t expected_len = 0u;

    if (packet == NULL || out_view == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (packet_len < QUENTRA_MIN_PACKET_LEN) {
        return QUENTRA_ERR_TRUNCATED_PACKET;
    }

    if (packet[0] != QUENTRA_MAGIC_0 ||
        packet[1] != QUENTRA_MAGIC_1 ||
        packet[2] != QUENTRA_MAGIC_2 ||
        packet[3] != QUENTRA_MAGIC_3) {
        return QUENTRA_ERR_INVALID_MAGIC;
    }
    memcpy(out_view->header.magic, packet, QUENTRA_MAGIC_LEN);
    offset += QUENTRA_MAGIC_LEN;

    out_view->header.version = packet[offset++];
    if (out_view->header.version != QUENTRA_PROTOCOL_VERSION) {
        return QUENTRA_ERR_UNSUPPORTED_VER;
    }

    out_view->header.profile = packet[offset++];
    if (!is_valid_profile(out_view->header.profile)) {
        return QUENTRA_ERR_UNSUPPORTED_PROF;
    }

    out_view->header.flags = read_u16_be(packet + offset);
    offset += QUENTRA_FLAGS_LEN;
    if (((unsigned int)out_view->header.flags & ~((unsigned int)QUENTRA_FLAGS_KNOWN)) != 0u) {
        return QUENTRA_ERR_INVALID_FLAGS;
    }

    memcpy(out_view->header.salt, packet + offset, QUENTRA_SALT_LEN);
    offset += QUENTRA_SALT_LEN;
    memcpy(out_view->header.nonce, packet + offset, QUENTRA_NONCE_LEN);
    offset += QUENTRA_NONCE_LEN;

    ct_len = read_u64_be(packet + offset);
    offset += QUENTRA_CT_LEN_FIELD;
    if (ct_len > QUENTRA_MAX_CIPHERTEXT_LEN) {
        return QUENTRA_ERR_OVERFLOW;
    }

    expected_len = quentra_packet_required_size(ct_len);
    if (expected_len == 0u || packet_len != expected_len) {
        return QUENTRA_ERR_TRUNCATED_PACKET;
    }

    out_view->header.ciphertext_len = ct_len;
    out_view->ciphertext = (ct_len > 0u) ? (packet + offset) : NULL;
    out_view->tag = packet + offset + (size_t)ct_len;
    out_view->total_packet_len = expected_len;

    return QUENTRA_OK;
}
