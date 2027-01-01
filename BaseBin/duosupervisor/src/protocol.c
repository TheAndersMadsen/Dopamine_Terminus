#include "protocol.h"

#include <stdlib.h>
#include <string.h>

static int buf_reserve(jbs_buf *b, size_t extra)
{
    if (b->err) return b->err;
    if (extra > JBSUP_PAYLOAD_MAX || b->len + extra > JBSUP_PAYLOAD_MAX) {
        b->err = -2;
        return b->err;
    }
    if (b->len + extra > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->len + extra) cap *= 2;
        uint8_t *p = realloc(b->data, cap);
        if (!p) {
            b->err = -1;
            return b->err;
        }
        b->data = p;
        b->cap = cap;
    }
    return 0;
}

void jbs_buf_init(jbs_buf *b, size_t cap)
{
    memset(b, 0, sizeof(*b));
    if (cap) buf_reserve(b, cap);
}

void jbs_buf_free(jbs_buf *b)
{
    free(b->data);
    memset(b, 0, sizeof(*b));
}

int jbs_buf_u8(jbs_buf *b, uint8_t v)
{
    if (buf_reserve(b, 1)) return b->err;
    b->data[b->len++] = v;
    return 0;
}

int jbs_buf_u16(jbs_buf *b, uint16_t v)
{
    if (buf_reserve(b, 2)) return b->err;
    b->data[b->len++] = (uint8_t)(v & 0xff);
    b->data[b->len++] = (uint8_t)(v >> 8);
    return 0;
}

int jbs_buf_u32(jbs_buf *b, uint32_t v)
{
    if (buf_reserve(b, 4)) return b->err;
    for (int i = 0; i < 4; i++) b->data[b->len++] = (uint8_t)(v >> (8 * i));
    return 0;
}

int jbs_buf_s32(jbs_buf *b, int32_t v)
{
    return jbs_buf_u32(b, (uint32_t)v);
}

int jbs_buf_u64(jbs_buf *b, uint64_t v)
{
    if (buf_reserve(b, 8)) return b->err;
    for (int i = 0; i < 8; i++) b->data[b->len++] = (uint8_t)(v >> (8 * i));
    return 0;
}

int jbs_buf_str(jbs_buf *b, const char *s)
{
    if (!s) s = "";
    size_t n = strlen(s);
    if (n >= JBSUP_PATH_MAX * 2) {
        b->err = -2;
        return b->err;
    }
    int r = jbs_buf_u32(b, (uint32_t)(n + 1));
    if (r) return r;
    if (buf_reserve(b, n + 1)) return b->err;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len++] = 0;
    return 0;
}

int jbs_buf_blob(jbs_buf *b, const void *data, size_t len)
{
    if (len > JBSUP_PAYLOAD_MAX) {
        b->err = -2;
        return b->err;
    }
    int r = jbs_buf_u32(b, (uint32_t)len);
    if (r) return r;
    if (len == 0) return 0;
    if (buf_reserve(b, len)) return b->err;
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

int jbs_buf_raw32(jbs_buf *b, const uint8_t v[32])
{
    if (buf_reserve(b, 32)) return b->err;
    memcpy(b->data + b->len, v, 32);
    b->len += 32;
    return 0;
}

static int r_need(jbs_reader *r, size_t n)
{
    if (r->err) return r->err;
    if (n > r->len || r->off > r->len - n) {
        r->err = -1;
        return -1;
    }
    return 0;
}

uint8_t jbs_r_u8(jbs_reader *r)
{
    if (r_need(r, 1)) return 0;
    return r->p[r->off++];
}

uint16_t jbs_r_u16(jbs_reader *r)
{
    if (r_need(r, 2)) return 0;
    uint16_t v = (uint16_t)(r->p[r->off] | (r->p[r->off + 1] << 8));
    r->off += 2;
    return v;
}

uint32_t jbs_r_u32(jbs_reader *r)
{
    if (r_need(r, 4)) return 0;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)r->p[r->off + i] << (8 * i);
    r->off += 4;
    return v;
}

int32_t jbs_r_s32(jbs_reader *r)
{
    return (int32_t)jbs_r_u32(r);
}

uint64_t jbs_r_u64(jbs_reader *r)
{
    if (r_need(r, 8)) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)r->p[r->off + i] << (8 * i);
    r->off += 8;
    return v;
}

const char *jbs_r_str(jbs_reader *r, char *out, size_t outsz)
{
    uint32_t n = jbs_r_u32(r);
    if (r->err) return NULL;
    if (n == 0 || n > JBSUP_PATH_MAX * 2 || (size_t)n > outsz) {
        r->err = -1;
        return NULL;
    }
    if (r_need(r, n)) return NULL;
    const uint8_t *p = r->p + r->off;
    if (p[n - 1] != 0 || memchr(p, 0, n - 1) != NULL) {
        r->err = -1;
        return NULL;
    }
    memcpy(out, p, n);
    r->off += n;
    return out;
}

int jbs_r_blob(jbs_reader *r, const uint8_t **data, uint32_t *len)
{
    uint32_t n = jbs_r_u32(r);
    if (r->err) return -1;
    if (r_need(r, n)) return -1;
    *data = r->p + r->off;
    *len = n;
    r->off += n;
    return 0;
}

int jbs_r_raw32(jbs_reader *r, uint8_t out[32])
{
    if (r_need(r, 32)) return -1;
    memcpy(out, r->p + r->off, 32);
    r->off += 32;
    return 0;
}

void jbs_hdr_encode(uint8_t out[JBSUP_HEADER_SIZE], uint16_t type, uint32_t payload_len,
                    uint32_t flags, uint32_t seq, int32_t status)
{
    memset(out, 0, JBSUP_HEADER_SIZE);
    uint32_t magic = JBSUP_MAGIC;
    for (int i = 0; i < 4; i++) out[JBSUP_OFF_MAGIC + i] = (uint8_t)(magic >> (8 * i));
    out[JBSUP_OFF_VERSION] = (uint8_t)(JBSUP_VERSION & 0xff);
    out[JBSUP_OFF_VERSION + 1] = (uint8_t)(JBSUP_VERSION >> 8);
    out[JBSUP_OFF_TYPE] = (uint8_t)(type & 0xff);
    out[JBSUP_OFF_TYPE + 1] = (uint8_t)(type >> 8);
    for (int i = 0; i < 4; i++) out[JBSUP_OFF_PAYLOAD_LEN + i] = (uint8_t)(payload_len >> (8 * i));
    for (int i = 0; i < 4; i++) out[JBSUP_OFF_FLAGS + i] = (uint8_t)(flags >> (8 * i));
    for (int i = 0; i < 4; i++) out[JBSUP_OFF_SEQ + i] = (uint8_t)(seq >> (8 * i));
    for (int i = 0; i < 4; i++) out[JBSUP_OFF_STATUS + i] = (uint8_t)((uint32_t)status >> (8 * i));
}

int jbs_hdr_decode(const uint8_t in[JBSUP_HEADER_SIZE], uint16_t *type, uint32_t *payload_len,
                   uint32_t *flags, uint32_t *seq, int32_t *status)
{
    uint32_t magic = 0;
    for (int i = 0; i < 4; i++) magic |= (uint32_t)in[JBSUP_OFF_MAGIC + i] << (8 * i);
    if (magic != JBSUP_MAGIC) return -1;
    uint16_t version = (uint16_t)(in[JBSUP_OFF_VERSION] | (in[JBSUP_OFF_VERSION + 1] << 8));
    uint32_t len = 0;
    for (int i = 0; i < 4; i++) len |= (uint32_t)in[JBSUP_OFF_PAYLOAD_LEN + i] << (8 * i);
    if (version != JBSUP_VERSION || len > JBSUP_PAYLOAD_MAX) return -2;
    if (type) *type = (uint16_t)(in[JBSUP_OFF_TYPE] | (in[JBSUP_OFF_TYPE + 1] << 8));
    if (payload_len) *payload_len = len;
    if (flags) {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v |= (uint32_t)in[JBSUP_OFF_FLAGS + i] << (8 * i);
        *flags = v;
    }
    if (seq) {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v |= (uint32_t)in[JBSUP_OFF_SEQ + i] << (8 * i);
        *seq = v;
    }
    if (status) {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) v |= (uint32_t)in[JBSUP_OFF_STATUS + i] << (8 * i);
        *status = (int32_t)v;
    }
    return 0;
}

void jbs_hex(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    out[2 * len] = 0;
}

int jbs_unhex(const char *hex, uint8_t out[32])
{
    if (!hex) return -1;
    /* exactly 64 hex digits are read; a trailing newline (SHA256SUMS line) is fine */
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char c = hex[2 * i + k];
            unsigned d;
            if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
            else return -1;
            v = (v << 4) | d;
        }
        out[i] = (uint8_t)v;
    }
    return 0;
}
