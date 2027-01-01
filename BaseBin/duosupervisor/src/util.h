#ifndef JBSUP_UTIL_H
#define JBSUP_UTIL_H

#include "jbsup_protocol.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

void s_strlcpy(char *dst, const char *src, size_t size);
uint64_t now_ms(void);
int msleep(unsigned ms);
/* 0 = got n bytes, -1 = EOF/error, -2 = timeout. fd must be non-blocking. */
int read_full(int fd, void *buf, size_t n, int timeout_ms);
int write_full(int fd, const void *buf, size_t n);
int valid_rel(const char *rel);
/* Maps an absolute path under /var/jb or /private/var/jb to a path relative
 * to the root fd ("" = the root). Returns 0 or -1. */
int resolve_rel(const char *path, char *rel, size_t relsz);
int peer_uid(int fd, uid_t *uid);
pid_t peer_pid(int fd);
int token_equal(const uint8_t a[JBSUP_TOKEN_BYTES], const uint8_t b[JBSUP_TOKEN_BYTES]);
int set_cloexec(int fd);
int set_nonblock(int fd, int on);
/* mkdir -p relative to dirfd; each component created 0755. */
int mkdir_p_at(int dirfd, const char *rel);
/* Recursive, symlink-safe removal of everything inside `dirfd` (the dir stays). */
int remove_children(int dirfd);
int dir_is_empty(int dirfd, int *empty);
int read_file_all(const char *path, uint8_t **data, size_t *len, size_t max);

#ifdef __cplusplus
}
#endif
#endif /* JBSUP_UTIL_H */
