#include "moi_plugin.h"
#include "monocypher.h"
#include "sha-256.h"
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

static int entropy(uint8_t *out, size_t count) {
#if defined(_WIN32)
    if (BCryptGenRandom(NULL, out, (ULONG)count, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        return 1;
#else
    int fd;
    do { fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        size_t used = 0;
        while (used < count) {
            ssize_t n = read(fd, out + used, count - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            used += (size_t)n;
        }
        close(fd);
        if (used == count) return 1;
    }
#endif
    crypto_wipe(out, count);
    return 0;
}

static void digest(uint8_t *out, const uint8_t *data, size_t len) {
    crypto_blake2b(out, 32, data, len);
}

// Chez can move bytevectors between calls. Keep the upstream context aligned
// on the stack, saving neither its output pointer nor its interior pointer.
static size_t sha_size(void) { return sizeof(struct Sha_256); }

static void sha_save(uint8_t *state, struct Sha_256 *ctx) {
    ctx->chunk_pos = NULL;
    ctx->hash = NULL;
    memcpy(state, ctx, sizeof *ctx);
    crypto_wipe(ctx, sizeof *ctx);
}

static void sha_start(uint8_t *state) {
    struct Sha_256 ctx = {0};
    uint8_t output[SIZE_OF_SHA_256_HASH];
    sha_256_init(&ctx, output);
    sha_save(state, &ctx);
}

static int sha_load(struct Sha_256 *ctx, const uint8_t *state) {
    memcpy(ctx, state, sizeof *ctx);
    if (!ctx->space_left || ctx->space_left > sizeof ctx->chunk ||
        ctx->total_len > UINT64_MAX / 8) return 0;
    ctx->chunk_pos = ctx->chunk + (sizeof ctx->chunk - ctx->space_left);
    return 1;
}

static int sha_update(uint8_t *state, const uint8_t *data, size_t offset, size_t n) {
    struct Sha_256 ctx;
    if (!sha_load(&ctx, state) || n > UINT64_MAX / 8 - ctx.total_len) return 0;
    uint8_t output[SIZE_OF_SHA_256_HASH];
    ctx.hash = output;
    if (n) sha_256_write(&ctx, data + offset, n);
    sha_save(state, &ctx);
    return 1;
}

static int sha_finish(uint8_t *state, uint8_t *out) {
    struct Sha_256 ctx;
    if (!sha_load(&ctx, state)) return 0;
    ctx.hash = out;
    sha_256_close(&ctx);
    crypto_wipe(&ctx, sizeof ctx);
    crypto_wipe(state, sizeof ctx);
    return 1;
}

// v1 | 24-byte random nonce | detached 16-byte tag | ciphertext
static int seal(uint8_t *out, const uint8_t *key, const uint8_t *src, size_t len,
                const uint8_t *ad, size_t ad_len) {
    out[0] = 1;
    if (!entropy(out + 1, 24)) return 0;
    crypto_aead_lock(out + 41, out + 25, key, out + 1, ad, ad_len, src, len);
    return 1;
}

static int unseal(uint8_t *out, const uint8_t *key, const uint8_t *src, size_t len,
                  const uint8_t *ad, size_t ad_len) {
    if (len < 41 || src[0] != 1) return 0;
    return crypto_aead_unlock(out, src + 25, key, src + 1, ad, ad_len,
                              src + 41, len - 41) == 0;
}

static void start(SDL_Window *window) {
    (void)window;
    moi_plugin_bind("moi_crypto_entropy", (void *)entropy);
    moi_plugin_bind("moi_crypto_digest", (void *)digest);
    moi_plugin_bind("moi_crypto_sha256", (void *)calc_sha_256);
    moi_plugin_bind("moi_crypto_sha256_size", (void *)sha_size);
    moi_plugin_bind("moi_crypto_sha256_start", (void *)sha_start);
    moi_plugin_bind("moi_crypto_sha256_update", (void *)sha_update);
    moi_plugin_bind("moi_crypto_sha256_finish", (void *)sha_finish);
    moi_plugin_bind("moi_crypto_seal", (void *)seal);
    moi_plugin_bind("moi_crypto_unseal", (void *)unseal);
    moi_plugin_bind("moi_crypto_wipe", (void *)crypto_wipe);
}
const MoiPluginV2 moi_moi_crypto_plugin = { .init = start };
