/*
 * tarx.h — streaming reader for the bootstrap archive with a sink interface.
 *
 * Supports POSIX ustar, PAX extended headers ("x", "g") and GNU long name /
 * long link records ("L", "K"), which covers what python's tarfile (PAX
 * format) and GNU/bsdtar produce for the Procursus Duo payload. Every member
 * is validated before the sink hears about it: names are relative to the
 * archive prefix, no "." / ".." components, no hardlinks, no device nodes, no
 * setuid/setgid bits, symlink targets stay inside the prefix. The SHA-256 of
 * the whole archive and of every regular member is computed on the fly.
 */
#ifndef JBSUP_TARX_H
#define JBSUP_TARX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    unsigned members;
    unsigned files;
    unsigned dirs;
    unsigned symlinks;
    unsigned skipped;   /* prefix container members ("./.", "./var") */
    unsigned stripped;  /* setuid/setgid bits cleared (JBS_TAR_STRIP_PRIV_BITS) */
    unsigned rewritten; /* absolute symlink targets re-rooted (JBS_TAR_REWRITE_ABSOLUTE) */
    uint64_t bytes;     /* regular-file payload bytes */
    uint8_t archive_sha256[32];
} jbs_tar_stats;

/* Optional sink behaviour. Zero is the supervisor's strict default: the
 * stock Procursus bootstrap (1900) carries three setuid binaries and one
 * absolute symlink to /var/db/timezone/localtime, both of which the strict
 * mode refuses. The sidestep extracts as mobile, where setuid bits are
 * meaningless anyway, and re-roots absolute targets under /var/jb. */
#define JBS_TAR_STRIP_PRIV_BITS   0x01u /* clear setuid/setgid instead of refusing */
#define JBS_TAR_REWRITE_ABSOLUTE  0x02u /* "/var/db/x" becomes "/var/jb/var/db/x" */

/* All callbacks return 0 on success, or a negative JBSUP_E_* code to abort.
 * relpath is relative to the archive prefix (e.g. "usr/bin/dpkg"), never
 * empty except for the prefix directory itself (""), which is reported once
 * through mkdir unless it is a container member that the archive does not
 * carry. */
typedef struct jbs_tar_sink {
    int (*mkdir)(void *ctx, const char *relpath, uint32_t mode, uint32_t uid, uint32_t gid);
    int (*file_begin)(void *ctx, const char *relpath, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size);
    int (*file_write)(void *ctx, const uint8_t *data, size_t len);
    int (*file_end)(void *ctx, const char *relpath, uint64_t size, const uint8_t sha256[32]);
    int (*symlink)(void *ctx, const char *relpath, const char *target, uint32_t uid, uint32_t gid);
    void *ctx;
    uint32_t flags; /* JBS_TAR_*; zero for the strict defaults */
} jbs_tar_sink;

/* Parses "hex  /abs/path" lines. `strip_prefix` is removed from each path
 * (e.g. "/var/jb/" so that "/var/jb/usr/bin/dpkg" becomes "usr/bin/dpkg").
 * Returns NULL on malformed input. Free with free(). */
typedef struct jbs_hashlist jbs_hashlist;
jbs_hashlist *jbs_hashlist_parse(const char *text, size_t len, const char *strip_prefix, size_t *count_out);
const uint8_t *jbs_hashlist_at(const jbs_hashlist *list, size_t index);
const char *jbs_hashlist_rel(const jbs_hashlist *list, size_t index);
const uint8_t *jbs_hashlist_find(const jbs_hashlist *list, const char *relpath);
size_t jbs_hashlist_count(const jbs_hashlist *list);
void jbs_hashlist_free(jbs_hashlist *list);

/* Streams `tar_path`, checks the archive hash, validates every member and
 * drives `sink`. `prefix` is the archive-internal prefix without "./"
 * (e.g. "var/jb"). Returns 0, or a negative JBSUP_E_* code with a message in
 * `err`. */
int jbs_tar_extract(const char *tar_path, const char *prefix, const uint8_t expected_archive_sha256[32],
                    const jbs_tar_sink *sink, jbs_tar_stats *stats, char *err, size_t errsz);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_TARX_H */
