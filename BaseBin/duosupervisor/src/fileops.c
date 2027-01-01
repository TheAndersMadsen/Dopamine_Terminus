/*
 * fileops.c — the supervisor's file operations. Every path that comes from
 * the wire is normalized lexically and must fall under one of the allowed
 * prefixes; nothing else on the data volume is reachable through the socket.
 * The token is the authentication; this policy is the blast-radius limit.
 */
#include "fileops.h"

#include "log.h"
#include "protocol.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const kAllowedPrefixes[] = {
    "/private/var/jb",
    "/var/jb",
    "/private/tmp",
    "/tmp",
    "/private/var/tmp",
    "/var/tmp",
    "/private/var/mobile",
    "/var/mobile",
    "/private/var/root",
    "/var/root",
    NULL,
};

/* Lexical normalization of an absolute path into `out` ("/a/../b" -> "/b").
 * Returns 0, or JBSUP_E_INVAL for a relative/empty path, JBSUP_E_REFUSED
 * when a ".." climbs above the root, JBSUP_E_TOO_LARGE when too long. */
int fo_normalize(const char *path, char *out, size_t outsz)
{
    if (!path || path[0] != '/') return JBSUP_E_INVAL;
    size_t n = strlen(path);
    if (n >= JBSUP_PATH_MAX || n >= outsz) return JBSUP_E_TOO_LARGE;
    const char *comp[256];
    size_t clen[256];
    size_t nc = 0;
    size_t i = 0;
    while (i < n) {
        while (i < n && path[i] == '/') i++;
        size_t start = i;
        while (i < n && path[i] != '/') i++;
        size_t len = i - start;
        if (len == 0) break;
        if (len == 1 && path[start] == '.') continue;
        if (len == 2 && path[start] == '.' && path[start + 1] == '.') {
            if (nc == 0) return JBSUP_E_REFUSED;
            nc--;
            continue;
        }
        if (nc == 256) return JBSUP_E_TOO_LARGE;
        comp[nc] = path + start;
        clen[nc] = len;
        nc++;
    }
    size_t o = 0;
    for (size_t k = 0; k < nc; k++) {
        out[o++] = '/';
        memcpy(out + o, comp[k], clen[k]);
        o += clen[k];
    }
    if (o == 0) out[o++] = '/';
    out[o] = '\0';
    return 0;
}

int fo_check_path(const char *path, char *norm, size_t normsz)
{
    int rc = fo_normalize(path, norm, normsz);
    if (rc) return rc;
    for (int i = 0; kAllowedPrefixes[i]; i++) {
        const char *p = kAllowedPrefixes[i];
        size_t pl = strlen(p);
        if (!strncmp(norm, p, pl) && (norm[pl] == '\0' || norm[pl] == '/')) return 0;
    }
    log_line("fileops: refused path %s (normalized %s)", path ? path : "(null)", norm);
    return JBSUP_E_REFUSED;
}

static int open_flags(uint32_t flags, int *create_mode)
{
    int oflags = O_WRONLY | O_NOFOLLOW | O_CLOEXEC;
    *create_mode = 0;
    if (flags & JBSUP_FILE_CREATE) {
        oflags |= O_CREAT;
        *create_mode = 1;
    }
    if (flags & JBSUP_FILE_TRUNC) oflags |= O_TRUNC;
    if (flags & JBSUP_FILE_APPEND) oflags |= O_APPEND;
    if (flags & JBSUP_FILE_EXCL) oflags |= O_EXCL;
    return oflags;
}

int fo_write(const char *path, uint32_t mode, uid_t uid, gid_t gid, uint32_t flags, uint64_t offset,
             const uint8_t *data, size_t len, uint64_t *written, int *errnop, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    int create = 0;
    int oflags = open_flags(flags, &create);
    int fd = open(norm, oflags, (mode_t)(mode & 07777));
    if (fd < 0) {
        if (errno == EEXIST) return JBSUP_E_EXISTS;
        if (errno == ENOENT) return JBSUP_E_NOT_FOUND;
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "open %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    if ((flags & JBSUP_FILE_SET_OWNER) && fchown(fd, uid, gid)) {
        /* non-root or unmapped ids: not fatal on the host */
    }
    if ((flags & JBSUP_FILE_SET_MODE) && fchmod(fd, (mode_t)(mode & 07777))) {
    }
    *written = 0;
    int fail = 0;
    while (len) {
        ssize_t n = pwrite(fd, data, len, (off_t)(offset + *written));
        if (n < 0) {
            if (errno == EINTR) continue;
            fail = 1;
            break;
        }
        data += n;
        len -= (size_t)n;
        *written += (uint64_t)n;
    }
    close(fd);
    if (fail) {
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "write %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    return 0;
}

int fo_read(const char *path, uint64_t offset, uint32_t len, uint8_t *out, uint32_t *out_len, int *errnop,
            char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    if (len > JBSUP_CHUNK_MAX) return JBSUP_E_TOO_LARGE;
    int fd = open(norm, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) return JBSUP_E_NOT_FOUND;
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "open %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    ssize_t n = pread(fd, out, len, (off_t)offset);
    close(fd);
    if (n < 0) {
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "read %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    *out_len = (uint32_t)n;
    return 0;
}

int fo_stat(const char *path, struct stat *st, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    if (lstat(norm, st)) {
        if (errno == ENOENT) return JBSUP_E_NOT_FOUND;
        if (err && errsz) snprintf(err, errsz, "stat %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    return 0;
}

static int remove_tree(const char *path)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return unlink(path);
    int rc = remove_children(fd);
    close(fd);
    if (rc) return rc;
    return rmdir(path);
}

int fo_delete(const char *path, uint32_t flags, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    struct stat st;
    if (lstat(norm, &st)) return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    if (!strcmp(norm, "/private/var/jb") || !strcmp(norm, "/var/jb") || !strcmp(norm, "/private/var/mobile") ||
        !strcmp(norm, "/var/mobile") || !strcmp(norm, "/tmp") || !strcmp(norm, "/private/tmp")) {
        return JBSUP_E_REFUSED; /* never remove a root prefix itself */
    }
    int r = (flags & JBSUP_DELETE_RECURSIVE) || S_ISDIR(st.st_mode) ? remove_tree(norm) : unlink(norm);
    if (r) {
        if (err && errsz) snprintf(err, errsz, "delete %s: %s", norm, strerror(errno));
        return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    }
    return 0;
}

int fo_mkdir(const char *path, uint32_t mode, uint32_t flags, uid_t uid, gid_t gid, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    if (flags & JBSUP_MKDIR_RECURSIVE) {
        /* create every missing component below the first allowed prefix */
        for (char *p = norm + 1; *p; p++) {
            if (*p != '/') continue;
            char save = *p;
            *p = '\0';
            mkdir(norm, 0755);
            *p = save;
        }
    }
    if (mkdir(norm, (mode_t)(mode & 07777))) {
        if (errno == EEXIST) return JBSUP_E_EXISTS;
        if (err && errsz) snprintf(err, errsz, "mkdir %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    if (lchown(norm, uid, gid)) {}
    if (chmod(norm, (mode_t)(mode & 07777))) {}
    return 0;
}

static int chown_recursive(const char *path, uid_t uid, gid_t gid)
{
    if (lchown(path, uid, gid)) return -1;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        return -1;
    }
    struct dirent *e;
    int rc = 0;
    while (rc == 0 && (e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char child[JBSUP_PATH_MAX];
        if (snprintf(child, sizeof(child), "%s/%s", path, e->d_name) >= (int)sizeof(child)) continue;
        rc = chown_recursive(child, uid, gid);
    }
    closedir(d);
    return rc;
}

int fo_chown(const char *path, uid_t uid, gid_t gid, uint32_t flags, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    int r = (flags & JBSUP_OP_RECURSIVE) ? chown_recursive(norm, uid, gid) : lchown(norm, uid, gid);
    if (r) {
        if (err && errsz) snprintf(err, errsz, "chown %s: %s", norm, strerror(errno));
        return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    }
    return 0;
}

int fo_chmod(const char *path, uint32_t mode, uint32_t flags, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    (void)flags;
    if (chmod(norm, (mode_t)(mode & 07777))) {
        if (err && errsz) snprintf(err, errsz, "chmod %s: %s", norm, strerror(errno));
        return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    }
    return 0;
}

int fo_symlink(const char *target, const char *path, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    if (strlen(target) >= JBSUP_PATH_MAX) return JBSUP_E_TOO_LARGE;
    if (symlink(target, norm)) {
        if (err && errsz) snprintf(err, errsz, "symlink %s: %s", norm, strerror(errno));
        return errno == EEXIST ? JBSUP_E_EXISTS : JBSUP_E_IO;
    }
    return 0;
}

int fo_list_dir(const char *path, jbs_buf *out, char *err, size_t errsz)
{
    char norm[JBSUP_PATH_MAX];
    int rc = fo_check_path(path, norm, sizeof(norm));
    if (rc) return rc;
    DIR *d = opendir(norm);
    if (!d) {
        if (errno == ENOENT) return JBSUP_E_NOT_FOUND;
        if (err && errsz) snprintf(err, errsz, "opendir %s: %s", norm, strerror(errno));
        return JBSUP_E_IO;
    }
    jbs_buf names;
    jbs_buf_init(&names, 4096);
    struct dirent *e;
    unsigned count = 0;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        size_t l = strlen(e->d_name) + 1;
        if (names.len + l > JBSUP_LIST_MAX || count >= 16384) {
            closedir(d);
            jbs_buf_free(&names);
            return JBSUP_E_TOO_LARGE;
        }
        if (names.len + l > names.cap) {
            size_t ncap = (names.len + l) * 2;
            uint8_t *np = realloc(names.data, ncap);
            if (!np) {
                closedir(d);
                jbs_buf_free(&names);
                return JBSUP_E_IO;
            }
            names.data = np;
            names.cap = ncap;
        }
        memcpy(names.data + names.len, e->d_name, l);
        names.len += l;
        count++;
    }
    closedir(d);
    jbs_buf_u32(out, count);
    jbs_buf_blob(out, names.data, names.len);
    jbs_buf_free(&names);
    return 0;
}

int fo_rename(const char *from, const char *to, char *err, size_t errsz)
{
    char n1[JBSUP_PATH_MAX], n2[JBSUP_PATH_MAX];
    int rc = fo_check_path(from, n1, sizeof(n1));
    if (rc) return rc;
    rc = fo_check_path(to, n2, sizeof(n2));
    if (rc) return rc;
    if (rename(n1, n2)) {
        if (err && errsz) snprintf(err, errsz, "rename %s -> %s: %s", n1, n2, strerror(errno));
        return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    }
    return 0;
}
