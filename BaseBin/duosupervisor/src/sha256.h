#ifndef JBSUP_SHA256_H
#define JBSUP_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 (FIPS 180-4). Streaming, no allocation. */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} jbs_sha256;

void jbs_sha256_init(jbs_sha256 *c);
void jbs_sha256_update(jbs_sha256 *c, const void *data, size_t len);
void jbs_sha256_final(jbs_sha256 *c, uint8_t out[32]);
void jbs_sha256_buf(const void *data, size_t len, uint8_t out[32]);

/* Hashes `fd` from its current offset to EOF (or up to `max_bytes`).
 * Returns 0, or -1 with errno set. *bytes receives the length hashed. */
int jbs_sha256_fd(int fd, uint64_t max_bytes, uint8_t out[32], uint64_t *bytes);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_SHA256_H */
