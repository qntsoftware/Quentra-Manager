#include "quentra_abi.h"

#include <limits.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
#include <unistd.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#define QUENTRA_KEYGEN_DEFAULT_ITERS 1024u

static uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64u - n));
}

static uint64_t gf2_add_u64(uint64_t a, uint64_t b) {
    return (a | b) - (a & b);
}

static uint64_t gf2_xtime(uint64_t a) {
    uint64_t mask = 0ULL - (a >> 63);
    return gf2_add_u64(a << 1, mask & 0x1BULL);
}

static uint64_t gf2_poly_mix(uint64_t a) {
    uint64_t t1 = gf2_xtime(a);
    uint64_t t2 = gf2_xtime(t1);
    uint64_t t3 = gf2_xtime(t2);
    uint64_t t4 = gf2_xtime(t3);
    return gf2_add_u64(gf2_add_u64(a, t1), t4);
}

static uint64_t load_le64(const uint8_t *src) {
    return ((uint64_t)src[0]) |
           ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) |
           ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) |
           ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) |
           ((uint64_t)src[7] << 56);
}

static void store_le64(uint8_t *dst, uint64_t val) {
    dst[0] = (uint8_t)(val & 0xFFu);
    dst[1] = (uint8_t)((val >> 8) & 0xFFu);
    dst[2] = (uint8_t)((val >> 16) & 0xFFu);
    dst[3] = (uint8_t)((val >> 24) & 0xFFu);
    dst[4] = (uint8_t)((val >> 32) & 0xFFu);
    dst[5] = (uint8_t)((val >> 40) & 0xFFu);
    dst[6] = (uint8_t)((val >> 48) & 0xFFu);
    dst[7] = (uint8_t)((val >> 56) & 0xFFu);
}

static void absorb_secret_bytes(
    uint64_t state[QUENTRA_BLOCK_WORDS],
    const uint64_t key_words[QUENTRA_BLOCK_WORDS],
    const uint8_t *data,
    size_t len,
    uint64_t domain_sep
) {
    size_t offset = 0u;
    uint8_t tail[32];
    size_t rem;
    size_t i;

    state[7] = gf2_add_u64(state[7], domain_sep) + (uint64_t)len;
    quentra_lane_weave_round(state, domain_sep, (uint64_t)len);

    while (offset + 32u <= len) {
        for (i = 0u; i < 4u; ++i) {
            state[i] = gf2_add_u64(state[i], load_le64(data + offset + i * 8u));
        }
        quentra_asm_permute_block(state, key_words, 16u);
        offset += 32u;
    }

    memset(tail, 0, sizeof(tail));
    rem = len - offset;
    if (rem > 0u) {
        memcpy(tail, data + offset, rem);
    }
    tail[rem] = 0x80u;
    for (i = 0u; i < 4u; ++i) {
        state[i] = gf2_add_u64(state[i], load_le64(tail + i * 8u));
    }
    quentra_secure_zero(tail, sizeof(tail));
    quentra_asm_permute_block(state, key_words, 16u);
}

quentra_status_t quentra_csprng_bytes(uint8_t *out, size_t len) {
    if (out == NULL && len > 0u) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (len == 0u) {
        return QUENTRA_OK;
    }

#if defined(_WIN32)
    {
        size_t offset = 0u;
        while (offset < len) {
            size_t rem = len - offset;
            ULONG chunk = (rem > (size_t)ULONG_MAX) ? ULONG_MAX : (ULONG)rem;
            NTSTATUS st = BCryptGenRandom(NULL, out + offset, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (st != 0) {
                quentra_secure_zero(out, len);
                return QUENTRA_ERR_RNG_FAILED;
            }
            offset += (size_t)chunk;
        }
        return QUENTRA_OK;
    }
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
    {
        size_t offset = 0u;
        while (offset < len) {
            size_t rem = len - offset;
            size_t chunk = (rem > 256u) ? 256u : rem;
            if (getentropy(out + offset, chunk) != 0) {
                quentra_secure_zero(out, len);
                return QUENTRA_ERR_RNG_FAILED;
            }
            offset += chunk;
        }
        return QUENTRA_OK;
    }
#else
    {
        int fd = open("/dev/urandom", O_RDONLY);
        size_t offset = 0u;
        if (fd < 0) {
            return QUENTRA_ERR_RNG_FAILED;
        }
        while (offset < len) {
            ssize_t n = read(fd, out + offset, len - offset);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                quentra_secure_zero(out, len);
                return QUENTRA_ERR_RNG_FAILED;
            }
            if (n == 0) {
                close(fd);
                quentra_secure_zero(out, len);
                return QUENTRA_ERR_RNG_FAILED;
            }
            offset += (size_t)n;
        }
        close(fd);
        return QUENTRA_OK;
    }
#endif
}

quentra_status_t quentra_keygen_random_bundle(
    uint8_t out_master_key[QUENTRA_MASTER_KEY_LEN],
    uint8_t out_salt[QUENTRA_SALT_LEN],
    uint8_t out_nonce[QUENTRA_NONCE_LEN]
) {
    quentra_status_t st;

    if (out_master_key == NULL || out_salt == NULL || out_nonce == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    st = quentra_csprng_bytes(out_master_key, QUENTRA_MASTER_KEY_LEN);
    if (st != QUENTRA_OK) {
        return st;
    }
    st = quentra_csprng_bytes(out_salt, QUENTRA_SALT_LEN);
    if (st != QUENTRA_OK) {
        quentra_secure_zero(out_master_key, QUENTRA_MASTER_KEY_LEN);
        return st;
    }
    st = quentra_csprng_bytes(out_nonce, QUENTRA_NONCE_LEN);
    if (st != QUENTRA_OK) {
        quentra_secure_zero(out_master_key, QUENTRA_MASTER_KEY_LEN);
        quentra_secure_zero(out_salt, QUENTRA_SALT_LEN);
        return st;
    }

    return QUENTRA_OK;
}

quentra_status_t quentra_keygen_derive_from_secret(
    const uint8_t *secret,
    size_t         secret_len,
    const uint8_t  salt[QUENTRA_SALT_LEN],
    const uint8_t *domain,
    size_t         domain_len,
    uint32_t       iterations,
    uint8_t        out_key[QUENTRA_MASTER_KEY_LEN]
) {
    const uint64_t kdf_init[QUENTRA_BLOCK_WORDS] = {
        0x6A09E667F3BCC909ULL, 0xBB67AE8584CAA73BULL,
        0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
        0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL,
        0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL
    };
    uint64_t state[QUENTRA_BLOCK_WORDS];
    uint64_t round_keys[QUENTRA_BLOCK_WORDS];
    uint64_t acc[QUENTRA_BLOCK_WORDS];
    uint32_t iters;
    uint32_t i;
    size_t w;

    if (salt == NULL || out_key == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (secret_len > 0u && secret == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }
    if (domain_len > 0u && domain == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    iters = (iterations == 0u) ? QUENTRA_KEYGEN_DEFAULT_ITERS : iterations;

    for (w = 0u; w < 4u; ++w) {
        round_keys[w] = load_le64(salt + w * 8u);
        round_keys[w + 4u] = gf2_add_u64(kdf_init[w + 4u], round_keys[w]);
    }
    memcpy(state, kdf_init, QUENTRA_BLOCK_BYTES);

    absorb_secret_bytes(state, round_keys, salt, QUENTRA_SALT_LEN, 0x5154524B53414C31ULL);
    absorb_secret_bytes(state, round_keys, domain, domain_len, 0x5154524B444F4D32ULL);
    absorb_secret_bytes(state, round_keys, secret, secret_len, 0x5154524B53454333ULL);

    memcpy(acc, state, QUENTRA_BLOCK_BYTES);
    for (i = 0u; i < iters; ++i) {
        uint64_t step_salt = gf2_poly_mix(round_keys[i & 3u] + (uint64_t)i);
        uint64_t step_epoch = ((uint64_t)i + 1ULL) * 0x9E3779B97F4A7C15ULL;

        quentra_lane_weave_round(state, step_salt, step_epoch);
        quentra_asm_diffuse_mix(state, round_keys);
        quentra_asm_permute_block(state, round_keys, 12u);

        for (w = 0u; w < QUENTRA_BLOCK_WORDS; ++w) {
            acc[w] = gf2_add_u64(acc[w], rotl64(state[w], (unsigned int)(((w * 7u) + 3u) & 63u)));
            acc[w] = acc[w] * ((state[(w + 1u) & 7u] << 1) | 1ULL);
        }
    }

    quentra_lane_unweave_fold(acc, state);
    quentra_asm_permute_block(acc, round_keys, 16u);

    for (w = 0u; w < 4u; ++w) {
        store_le64(out_key + w * 8u, acc[w]);
    }

    quentra_secure_zero(state, sizeof(state));
    quentra_secure_zero(round_keys, sizeof(round_keys));
    quentra_secure_zero(acc, sizeof(acc));

    return QUENTRA_OK;
}
