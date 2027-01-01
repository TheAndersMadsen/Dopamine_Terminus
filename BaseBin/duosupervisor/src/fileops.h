/*
 * fileops.h — path policy and file operations of the supervisor (v1).
 */
#ifndef JBSUP_FILEOPS_H
#define JBSUP_FILEOPS_H

#include "jbsup_protocol.h"
#include "protocol.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Lexical normalization of an absolute path (".." is resolved, not followed).
 * 0, or JBSUP_E_INVAL / E_REFUSED / E_TOO_LARGE. */
int fo_normalize(const char *path, char *out, size_t outsz);

/* 0 when the normalized path lies under an allowed prefix, else JBSUP_E_*. */
int fo_check_path(const char *path, char *norm, size_t normsz);

int fo_write(const char *path, uint32_t mode, uid_t uid, gid_t gid, uint32_t flags, uint64_t offset,
             const uint8_t *data, size_t len, uint64_t *written, int *errnop, char *err, size_t errsz);
int fo_read(const char *path, uint64_t offset, uint32_t len, uint8_t *out, uint32_t *out_len, int *errnop,
            char *err, size_t errsz);
int fo_stat(const char *path, struct stat *st, char *err, size_t errsz);
int fo_delete(const char *path, uint32_t flags, char *err, size_t errsz);
int fo_mkdir(const char *path, uint32_t mode, uint32_t flags, uid_t uid, gid_t gid, char *err, size_t errsz);
int fo_chown(const char *path, uid_t uid, gid_t gid, uint32_t flags, char *err, size_t errsz);
int fo_chmod(const char *path, uint32_t mode, uint32_t flags, char *err, size_t errsz);
int fo_symlink(const char *target, const char *path, char *err, size_t errsz);
/* Appends "count=u32 names=blob" to `out`. */
int fo_list_dir(const char *path, jbs_buf *out, char *err, size_t errsz);
int fo_rename(const char *from, const char *to, char *err, size_t errsz);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_FILEOPS_H */
