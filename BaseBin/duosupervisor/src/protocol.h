/*
 * protocol.h — encode/decode helpers for jbsup_protocol.h (internal to the
 * supervisor and the app-side client; not part of the wire format).
 */
#ifndef JBSUP_PROTOCOL_IMPL_H
#define JBSUP_PROTOCOL_IMPL_H

#include "jbsup_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int err; /* 0 ok, -1 out of memory, -2 over JBSUP_PAYLOAD_MAX */
} jbs_buf;

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t off;
    int err; /* 0 ok, -1 truncated / malformed */
} jbs_reader;

void jbs_buf_init(jbs_buf *b, size_t cap);
void jbs_buf_free(jbs_buf *b);
int jbs_buf_u8(jbs_buf *b, uint8_t v);
int jbs_buf_u16(jbs_buf *b, uint16_t v);
int jbs_buf_u32(jbs_buf *b, uint32_t v);
int jbs_buf_s32(jbs_buf *b, int32_t v);
int jbs_buf_u64(jbs_buf *b, uint64_t v);
/* Appends u32 length (including the NUL) + bytes + NUL. Empty string allowed. */
int jbs_buf_str(jbs_buf *b, const char *s);
/* Appends u32 length + bytes. */
int jbs_buf_blob(jbs_buf *b, const void *data, size_t len);
int jbs_buf_raw32(jbs_buf *b, const uint8_t v[32]);

uint8_t jbs_r_u8(jbs_reader *r);
uint16_t jbs_r_u16(jbs_reader *r);
uint32_t jbs_r_u32(jbs_reader *r);
int32_t jbs_r_s32(jbs_reader *r);
uint64_t jbs_r_u64(jbs_reader *r);
/* Copies into out (NUL-terminated). Returns out, or NULL when malformed. */
const char *jbs_r_str(jbs_reader *r, char *out, size_t outsz);
/* Points *data at the next blob. Returns 0, or -1 when malformed. */
int jbs_r_blob(jbs_reader *r, const uint8_t **data, uint32_t *len);
int jbs_r_raw32(jbs_reader *r, uint8_t out[32]);

void jbs_hdr_encode(uint8_t out[JBSUP_HEADER_SIZE], uint16_t type, uint32_t payload_len,
                    uint32_t flags, uint32_t seq, int32_t status);
/* Returns 0, or -1 (bad magic), -2 (bad version / payload length). */
int jbs_hdr_decode(const uint8_t in[JBSUP_HEADER_SIZE], uint16_t *type, uint32_t *payload_len,
                   uint32_t *flags, uint32_t *seq, int32_t *status);

/* Hex (lower case) of `len` bytes into out (2*len+1 bytes). */
void jbs_hex(const uint8_t *data, size_t len, char *out);
/* Parses 64 hex chars into out[32]. Returns 0 or -1. */
int jbs_unhex(const char *hex, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_PROTOCOL_IMPL_H */
