#include "tarx.h"

#include "jbsup_protocol.h"
#include "protocol.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BLOCK 512u
#define PAX_MAX (1024u * 1024u)

typedef struct {
    int fd;
    uint8_t buf[64 * 1024];
    size_t len;
    size_t off;
    jbs_sha256 total;
    int eof;
} stream;

static int fail(char *err, size_t errsz, int code, const char *fmt, const char *a, const char *b)
{
    if (err && errsz) snprintf(err, errsz, fmt, a, b);
    return code;
}

static int s_fill(stream *s, size_t need)
{
    if (s->off) {
        memmove(s->buf, s->buf + s->off, s->len - s->off);
        s->len -= s->off;
        s->off = 0;
    }
    while (s->len < need && !s->eof) {
        ssize_t n = read(s->fd, s->buf + s->len, sizeof(s->buf) - s->len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            s->eof = 1;
            break;
        }
        jbs_sha256_update(&s->total, s->buf + s->len, (size_t)n);
        s->len += (size_t)n;
    }
    return 0;
}

/* Exact read of n bytes (n <= 64 KiB). 0 ok, -1 IO error, -2 premature EOF. */
static int s_read(stream *s, void *dst, size_t n)
{
    uint8_t *d = dst;
    while (n) {
        if (s->off == s->len) {
            if (s_fill(s, 1)) return -1;
            if (s->off == s->len) return -2;
        }
        size_t take = s->len - s->off;
        if (take > n) take = n;
        memcpy(d, s->buf + s->off, take);
        s->off += take;
        d += take;
        n -= take;
    }
    return 0;
}

static int s_skip(stream *s, uint64_t n)
{
    uint8_t scratch[BLOCK];
    while (n) {
        size_t take = n > sizeof(scratch) ? sizeof(scratch) : (size_t)n;
        int r = s_read(s, scratch, take);
        if (r) return r;
        n -= take;
    }
    return 0;
}

static int s_finish(stream *s)
{
    for (;;) {
        if (s_fill(s, 1)) return -1;
        if (s->off == s->len) return s->eof ? 0 : -1;
        s->off = s->len;
    }
}

static uint64_t parse_num(const char *field, size_t width)
{
    if ((uint8_t)field[0] & 0x80) {
        /* GNU base-256 */
        uint64_t v = (uint8_t)field[0] & 0x7f;
        for (size_t i = 1; i < width; i++) v = (v << 8) | (uint8_t)field[i];
        return v;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < width && (field[i] == ' ' || field[i] == '\0')) i++;
    for (; i < width && field[i] >= '0' && field[i] <= '7'; i++) v = (v << 3) | (uint64_t)(field[i] - '0');
    return v;
}

static void copy_field(char *dst, size_t dstsz, const char *src, size_t width)
{
    size_t n = width;
    while (n && src[n - 1] == '\0') n--;
    if (n >= dstsz) n = dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int checksum_ok(const uint8_t h[BLOCK])
{
    uint64_t want = parse_num((const char *)h + 148, 8);
    unsigned sum = 0, signedsum = 0;
    for (unsigned i = 0; i < BLOCK; i++) {
        uint8_t c = (i >= 148 && i < 156) ? ' ' : h[i];
        sum += c;
        signedsum += (unsigned)(signed char)c;
    }
    return sum == want || signedsum == want;
}

typedef struct {
    char path[JBSUP_PATH_MAX];
    char link[JBSUP_PATH_MAX];
    uint64_t size;
    uint32_t uid, gid;
    int has_path, has_link, has_size, has_uid, has_gid;
} paxvars;

static void pax_reset(paxvars *p)
{
    memset(p, 0, sizeof(*p));
}

static int pax_parse(char *data, size_t len, paxvars *out)
{
    size_t pos = 0;
    while (pos < len) {
        /* "<len> <key>=<value>\n" where <len> counts the whole record */
        char *end = NULL;
        unsigned long reclen = strtoul(data + pos, &end, 10);
        if (reclen == 0 || reclen > len - pos || end == data + pos || *end != ' ') return -1;
        size_t start = (size_t)(end - data) + 1;
        size_t stop = pos + reclen;
        if (data[stop - 1] != '\n') return -1;
        data[stop - 1] = '\0';
        char *eq = strchr(data + start, '=');
        if (!eq) return -1;
        *eq = '\0';
        const char *key = data + start;
        const char *val = eq + 1;
        if (!strcmp(key, "path")) {
            if (strlen(val) >= sizeof(out->path)) return -1;
            strcpy(out->path, val);
            out->has_path = 1;
        } else if (!strcmp(key, "linkpath")) {
            if (strlen(val) >= sizeof(out->link)) return -1;
            strcpy(out->link, val);
            out->has_link = 1;
        } else if (!strcmp(key, "size")) {
            out->size = strtoull(val, NULL, 10);
            out->has_size = 1;
        } else if (!strcmp(key, "uid")) {
            out->uid = (uint32_t)strtoul(val, NULL, 10);
            out->has_uid = 1;
        } else if (!strcmp(key, "gid")) {
            out->gid = (uint32_t)strtoul(val, NULL, 10);
            out->has_gid = 1;
        }
        pos = stop;
    }
    return 0;
}

/* Normalises a member name to a path relative to `prefix`. Returns
 * 0 = inside prefix (*rel filled), 1 = prefix container (skip), -1 = outside. */
static int normalize_name(const char *name, const char *prefix, char *rel, size_t relsz)
{
    const char *n = name;
    while (!strncmp(n, "./", 2)) n += 2;
    if (!*n || !strcmp(n, ".")) return 1;
    /* directory members may carry a trailing slash ("var/", "var/jb/usr/") */
    char trimmed[JBSUP_PATH_MAX];
    size_t nl = strlen(n);
    if (nl > 1 && n[nl - 1] == '/') {
        if (nl >= sizeof(trimmed)) return -1;
        memcpy(trimmed, n, nl - 1);
        trimmed[nl - 1] = '\0';
        n = trimmed;
    }
    size_t plen = strlen(prefix);
    /* the first component of the prefix on its own ("var") is a container */
    const char *slash = strchr(prefix, '/');
    if (slash && strlen(n) == (size_t)(slash - prefix) && !strncmp(n, prefix, strlen(n))) return 1;
    if (!strncmp(n, prefix, plen) && (n[plen] == '\0' || n[plen] == '/')) {
        const char *rest = n + plen;
        if (*rest == '/') rest++;
        if (strlen(rest) >= relsz) return -1;
        strcpy(rel, rest);
        return 0;
    }
    return -1;
}

static int valid_rel(const char *rel)
{
    if (!*rel) return 1;
    const char *p = rel;
    for (;;) {
        const char *q = strchr(p, '/');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        if (n == 0 || n > 255) return 0;
        if ((n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) return 0;
        if (!q) return 1;
        p = q + 1;
    }
}

static unsigned depth_of(const char *rel)
{
    unsigned d = 0;
    for (const char *p = rel; *p; p++) if (*p == '/') d++;
    return d;
}

/* A symlink target may be absolute under /var/jb (or /private/var/jb), or
 * relative as long as it cannot lexically climb above the prefix. */
static int safe_target(const char *rel, const char *target)
{
    static const char *abs[] = { "/var/jb", "/private/var/jb" };
    for (size_t i = 0; i < 2; i++) {
        size_t n = strlen(abs[i]);
        if (!strncmp(target, abs[i], n) && (target[n] == '\0' || target[n] == '/')) {
            const char *r = target + n;
            if (*r == '/') r++;
            return strlen(r) < JBSUP_PATH_MAX && valid_rel(r);
        }
    }
    if (target[0] == '/' || strlen(target) >= JBSUP_PATH_MAX) return 0;
    int depth = (int)depth_of(rel); /* the link lives in rel's directory */
    const char *p = target;
    for (;;) {
        const char *q = strchr(p, '/');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        if (n == 0 || n > 255) return 0;
        if (n == 1 && p[0] == '.') {
            /* same directory */
        } else if (n == 2 && p[0] == '.' && p[1] == '.') {
            if (--depth < 0) return 0;
        }
        if (!q) return 1;
        p = q + 1;
    }
}

struct jbs_hashlist {
    size_t count;
    struct {
        char *rel;
        uint8_t sha[32];
    } *items;
};

size_t jbs_hashlist_count(const jbs_hashlist *list)
{
    return list ? list->count : 0;
}

jbs_hashlist *jbs_hashlist_parse(const char *text, size_t len, const char *strip_prefix, size_t *count_out)
{
    jbs_hashlist *list = calloc(1, sizeof(*list));
    if (!list) return NULL;
    size_t cap = 0;
    size_t pos = 0;
    size_t plen = strlen(strip_prefix);
    while (pos < len) {
        const char *line = text + pos;
        size_t n = 0;
        while (pos + n < len && text[pos + n] != '\n') n++;
        pos += n + 1;
        if (n == 0 || line[0] == '#') continue;
        while (n && (line[n - 1] == '\r' || line[n - 1] == ' ')) n--;
        if (n < 66 || line[64] != ' ') goto bad;
        char hex[65];
        memcpy(hex, line, 64);
        hex[64] = '\0';
        /* sha256sum writes two spaces ("hex  path"); one is accepted too */
        size_t poff = 65;
        while (poff < n && line[poff] == ' ') poff++;
        if (poff >= n) goto bad;
        const char *path = line + poff;
        size_t pn = n - poff;
        /* the prefix carries its own slash ("/var/jb/"), so what follows is the relative path */
        if (pn < plen || strncmp(path, strip_prefix, plen)) goto bad;
        if (pn == plen) goto bad; /* the prefix itself is not a file */
        const char *r = path + plen;
        if (*r == '/') r++;
        char rel[JBSUP_PATH_MAX];
        size_t rn = pn - (size_t)(r - path); /* this line only; the text is newline separated */
        if (rn == 0 || rn >= sizeof(rel)) goto bad;
        memcpy(rel, r, rn);
        rel[rn] = '\0';
        if (!valid_rel(rel)) goto bad;
        if (list->count == cap) {
            cap = cap ? cap * 2 : 64;
            void *p = realloc(list->items, cap * sizeof(*list->items));
            if (!p) goto bad;
            list->items = p;
        }
        list->items[list->count].rel = strdup(rel);
        if (!list->items[list->count].rel) goto bad;
        if (jbs_unhex(hex, list->items[list->count].sha)) {
            free(list->items[list->count].rel);
            goto bad;
        }
        list->count++;
    }
    if (count_out) *count_out = list->count;
    return list;
bad:
    jbs_hashlist_free(list);
    return NULL;
}

const char *jbs_hashlist_rel(const jbs_hashlist *list, size_t index)
{
    if (!list || index >= list->count) return NULL;
    return list->items[index].rel;
}

const uint8_t *jbs_hashlist_at(const jbs_hashlist *list, size_t index)
{
    if (!list || index >= list->count) return NULL;
    return list->items[index].sha;
}

const uint8_t *jbs_hashlist_find(const jbs_hashlist *list, const char *relpath)
{
    if (!list) return NULL;
    for (size_t i = 0; i < list->count; i++) {
        if (!strcmp(list->items[i].rel, relpath)) return list->items[i].sha;
    }
    return NULL;
}

void jbs_hashlist_free(jbs_hashlist *list)
{
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) free(list->items[i].rel);
    free(list->items);
    free(list);
}

static uint64_t round_block(uint64_t n)
{
    return (n + BLOCK - 1) / BLOCK * BLOCK;
}

int jbs_tar_extract(const char *tar_path, const char *prefix, const uint8_t expected_archive_sha256[32],
                    const jbs_tar_sink *sink, jbs_tar_stats *stats, char *err, size_t errsz)
{
    memset(stats, 0, sizeof(*stats));
    if (err && errsz) err[0] = '\0';
    stream *s = calloc(1, sizeof(*s));
    if (!s) return fail(err, errsz, JBSUP_E_IO, "out of memory", NULL, NULL);
    s->fd = open(tar_path, O_RDONLY | O_CLOEXEC);
    if (s->fd < 0) {
        free(s);
        return fail(err, errsz, JBSUP_E_NOT_FOUND, "cannot open archive: %s", tar_path, NULL);
    }
    jbs_sha256_init(&s->total);

    paxvars global, next, eff;
    pax_reset(&global);
    pax_reset(&next);
    char longname[JBSUP_PATH_MAX];
    char longlink[JBSUP_PATH_MAX];
    int have_longname = 0, have_longlink = 0;
    uint8_t h[BLOCK];
    uint8_t *scratch = malloc(64 * 1024);
    int rc = 0;
    if (!scratch) rc = fail(err, errsz, JBSUP_E_IO, "out of memory", NULL, NULL);

    while (!rc) {
        int r = s_read(s, h, BLOCK);
        if (r == -2) break; /* EOF without end marker: accept */
        if (r == -1) { rc = fail(err, errsz, JBSUP_E_IO, "read error on archive", NULL, NULL); break; }
        int allzero = 1;
        for (unsigned i = 0; i < BLOCK; i++) if (h[i]) { allzero = 0; break; }
        if (allzero) {
            if (s_finish(s)) rc = fail(err, errsz, JBSUP_E_IO, "read error on archive tail", NULL, NULL);
            break;
        }
        if (!checksum_ok(h)) { rc = fail(err, errsz, JBSUP_E_INVAL, "tar header checksum mismatch", NULL, NULL); break; }

        char name[JBSUP_PATH_MAX];
        char type = (char)h[156];
        copy_field(name, sizeof(name), (const char *)h, 100);
        if (!strncmp((const char *)h + 257, "ustar", 5)) {
            char pre[156];
            copy_field(pre, sizeof(pre), (const char *)h + 345, 155);
            if (pre[0]) {
                if (strlen(pre) + 1 + strlen(name) >= sizeof(name)) { rc = fail(err, errsz, JBSUP_E_INVAL, "member name too long", NULL, NULL); break; }
                char joined[JBSUP_PATH_MAX * 2];
                snprintf(joined, sizeof(joined), "%s/%s", pre, name);
                strcpy(name, joined);
            }
        }
        uint64_t size = parse_num((const char *)h + 124, 12);
        uint32_t mode = (uint32_t)parse_num((const char *)h + 100, 8);
        uint32_t uid = (uint32_t)parse_num((const char *)h + 108, 8);
        uint32_t gid = (uint32_t)parse_num((const char *)h + 116, 8);
        char link[JBSUP_PATH_MAX];
        copy_field(link, sizeof(link), (const char *)h + 157, 100);

        if (type == 'x' || type == 'X' || type == 'g') {
            if (size >= PAX_MAX) { rc = fail(err, errsz, JBSUP_E_INVAL, "extended header too large", NULL, NULL); break; }
            char *data = malloc((size_t)size + 1);
            if (!data) { rc = fail(err, errsz, JBSUP_E_IO, "out of memory", NULL, NULL); break; }
            r = s_read(s, data, (size_t)size);
            if (r == 0) r = s_skip(s, round_block(size) - size);
            if (r) { free(data); rc = fail(err, errsz, JBSUP_E_IO, "short read in extended header", NULL, NULL); break; }
            int bad = pax_parse(data, (size_t)size, type == 'g' ? &global : &next);
            free(data);
            if (bad) { rc = fail(err, errsz, JBSUP_E_INVAL, "malformed extended header", NULL, NULL); break; }
            continue;
        }
        if (type == 'L' || type == 'K') {
            char *dst = type == 'L' ? longname : longlink;
            if (size == 0 || size >= JBSUP_PATH_MAX) { rc = fail(err, errsz, JBSUP_E_INVAL, "long name record too large", NULL, NULL); break; }
            r = s_read(s, dst, (size_t)size);
            if (r == 0) r = s_skip(s, round_block(size) - size);
            if (r) { rc = fail(err, errsz, JBSUP_E_IO, "short read in long name record", NULL, NULL); break; }
            dst[size - 1] = '\0'; /* records are NUL terminated; be safe */
            if (type == 'L') have_longname = 1;
            else have_longlink = 1;
            continue;
        }

        /* A real member: apply GNU long records, then PAX overrides. */
        if (have_longname) { strcpy(name, longname); have_longname = 0; }
        if (have_longlink) { strcpy(link, longlink); have_longlink = 0; }
        eff = global;
        if (next.has_path) strcpy(eff.path, next.path), eff.has_path = 1;
        if (next.has_link) strcpy(eff.link, next.link), eff.has_link = 1;
        if (next.has_size) eff.size = next.size, eff.has_size = 1;
        if (next.has_uid) eff.uid = next.uid, eff.has_uid = 1;
        if (next.has_gid) eff.gid = next.gid, eff.has_gid = 1;
        pax_reset(&next);
        if (eff.has_path) strcpy(name, eff.path);
        if (eff.has_link) strcpy(link, eff.link);
        if (eff.has_size) size = eff.size;
        if (eff.has_uid) uid = eff.uid;
        if (eff.has_gid) gid = eff.gid;

        char rel[JBSUP_PATH_MAX];
        int norm = normalize_name(name, prefix, rel, sizeof(rel));
        if (norm < 0) {
            rc = fail(err, errsz, JBSUP_E_REFUSED, "member outside prefix refused: %s", name, NULL);
            break;
        }
        if (norm == 1) {
            if (type != '5') { rc = fail(err, errsz, JBSUP_E_REFUSED, "prefix container is not a directory: %s", name, NULL); break; }
            if (s_skip(s, round_block(size))) { rc = fail(err, errsz, JBSUP_E_IO, "short read", NULL, NULL); break; }
            stats->skipped++;
            continue;
        }
        if (!valid_rel(rel)) {
            rc = fail(err, errsz, JBSUP_E_REFUSED, "unsafe member name refused: %s", name, NULL);
            break;
        }
        mode &= 07777u;
        if (mode & 06000u) {
            if (sink->flags & JBS_TAR_STRIP_PRIV_BITS) {
                /* extracted by an unprivileged user: the bits could not be
                 * kept, and nothing in this tree is ever run setuid */
                mode &= ~06000u;
                stats->stripped++;
            } else {
                rc = fail(err, errsz, JBSUP_E_REFUSED, "setuid/setgid member refused: %s", rel, NULL);
                break;
            }
        }
        if ((mode & 01000u) && type != '5') mode &= ~01000u;
        stats->members++;

        if (type == '5') {
            if (round_block(size) && s_skip(s, round_block(size))) { rc = fail(err, errsz, JBSUP_E_IO, "short read", NULL, NULL); break; }
            stats->dirs++;
            rc = sink->mkdir(sink->ctx, rel, mode, uid, gid);
            if (rc) rc = fail(err, errsz, rc, "mkdir failed for %s", rel, NULL);
        } else if (type == '0' || type == '\0' || type == '7') {
            if (size >= (uint64_t)1 << 32) { rc = fail(err, errsz, JBSUP_E_REFUSED, "member too large: %s", rel, NULL); break; }
            stats->files++;
            jbs_sha256 ms;
            jbs_sha256_init(&ms);
            rc = sink->file_begin(sink->ctx, rel, mode, uid, gid, size);
            if (rc) { rc = fail(err, errsz, rc, "cannot create %s", rel, NULL); break; }
            uint64_t remaining = size;
            while (remaining) {
                size_t take = remaining > 64 * 1024 ? 64 * 1024 : (size_t)remaining;
                if (s_read(s, scratch, take)) { rc = fail(err, errsz, JBSUP_E_IO, "short read in %s", rel, NULL); break; }
                jbs_sha256_update(&ms, scratch, take);
                rc = sink->file_write(sink->ctx, scratch, take);
                if (rc) { rc = fail(err, errsz, rc, "write failed in %s", rel, NULL); break; }
                stats->bytes += take;
                remaining -= take;
            }
            if (rc) break;
            if (s_skip(s, round_block(size) - size)) { rc = fail(err, errsz, JBSUP_E_IO, "short read in %s", rel, NULL); break; }
            uint8_t sha[32];
            jbs_sha256_final(&ms, sha);
            rc = sink->file_end(sink->ctx, rel, size, sha);
            if (rc) rc = fail(err, errsz, rc, "verification failed for %s", rel, NULL);
        } else if (type == '2') {
            if (round_block(size) && s_skip(s, round_block(size))) { rc = fail(err, errsz, JBSUP_E_IO, "short read", NULL, NULL); break; }
            const char *target = link;
            char rerooted[JBSUP_PATH_MAX];
            if (!safe_target(rel, link) && (sink->flags & JBS_TAR_REWRITE_ABSOLUTE) && link[0] == '/') {
                /* Dopamine's fix for bootstraps that still point outside the
                 * prefix: re-root the target, e.g. /var/db/x -> /var/jb/var/db/x.
                 * The result goes through the same check; anything with ".."
                 * or an over-long path is still refused. */
                int n = snprintf(rerooted, sizeof(rerooted), "/var/jb%s", link);
                if (n > 0 && (size_t)n < sizeof(rerooted) && safe_target(rel, rerooted)) {
                    target = rerooted;
                    stats->rewritten++;
                }
            }
            if (!safe_target(rel, target)) { rc = fail(err, errsz, JBSUP_E_REFUSED, "symlink target refused: %s -> %s", rel, link); break; }
            stats->symlinks++;
            rc = sink->symlink(sink->ctx, rel, target, uid, gid);
            if (rc) rc = fail(err, errsz, rc, "symlink failed for %s", rel, NULL);
        } else if (type == '1') {
            rc = fail(err, errsz, JBSUP_E_REFUSED, "hardlink member refused: %s", rel, NULL);
        } else if (type == '3' || type == '4' || type == '6') {
            rc = fail(err, errsz, JBSUP_E_REFUSED, "device/fifo member refused: %s", rel, NULL);
        } else {
            rc = fail(err, errsz, JBSUP_E_REFUSED, "unsupported member type refused: %s", rel, NULL);
        }
    }

    if (rc == 0 && s_finish(s)) rc = fail(err, errsz, JBSUP_E_IO, "read error on archive tail", NULL, NULL);
    jbs_sha256_final(&s->total, stats->archive_sha256);
    if (rc == 0 && expected_archive_sha256 && memcmp(stats->archive_sha256, expected_archive_sha256, 32)) {
        rc = fail(err, errsz, JBSUP_E_HASH_MISMATCH, "archive SHA-256 does not match SHA256SUMS", NULL, NULL);
    }
    free(scratch);
    close(s->fd);
    free(s);
    return rc;
}
