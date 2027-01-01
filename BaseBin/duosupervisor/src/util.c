#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#ifndef LOCAL_PEERPID
#define LOCAL_PEERPID 0x002 /* getsockopt(SOL_LOCAL, ...) on Darwin */
#endif
#include <time.h>
#include <unistd.h>

void s_strlcpy(char *dst, const char *src, size_t size)
{
    size_t n = strlen(src);
    if (n >= size) n = size - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

int msleep(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    return nanosleep(&ts, NULL);
}

static int wait_readable(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int r;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    return r;
}

static int wait_writable(int fd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int r;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    return r;
}

int read_full(int fd, void *buf, size_t n, int timeout_ms)
{
    uint8_t *p = buf;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r > 0) {
            p += r;
            n -= (size_t)r;
            continue;
        }
        if (r == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (now_ms() > deadline) return -2;
            wait_readable(fd, 250);
            continue;
        }
        return -1;
    }
    return 0;
}

int write_full(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r > 0) {
            p += r;
            n -= (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_writable(fd, 5000) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

int valid_rel(const char *rel)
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

int resolve_rel(const char *path, char *rel, size_t relsz)
{
    static const char *candidates[] = { "/var/jb", "/private/var/jb" };
    if (path[0] != '/') return -1;
    for (size_t i = 0; i < 2; i++) {
        const char *c = candidates[i];
        size_t n = strlen(c);
        if (!strncmp(path, c, n) && (path[n] == '\0' || path[n] == '/')) {
            const char *r = path + n;
            if (*r == '/') r++;
            if (strlen(r) < relsz && valid_rel(r)) {
                s_strlcpy(rel, r, relsz);
                return 0;
            }
        }
    }
    return -1;
}

int peer_uid(int fd, uid_t *uid)
{
#ifdef __APPLE__
    gid_t gid;
    if (getpeereid(fd, uid, &gid) != 0) return -1;
    return 0;
#else
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return -1;
    *uid = cred.uid;
    return 0;
#endif
}

pid_t peer_pid(int fd)
{
#ifdef __APPLE__
    pid_t pid = -1;
    socklen_t len = sizeof(pid);
    if (getsockopt(fd, 0, LOCAL_PEERPID, &pid, &len) != 0) return -1;
    return pid;
#else
    (void)fd;
    return -1;
#endif
}

int token_equal(const uint8_t a[JBSUP_TOKEN_BYTES], const uint8_t b[JBSUP_TOKEN_BYTES])
{
    uint8_t d = 0;
    for (size_t i = 0; i < JBSUP_TOKEN_BYTES; i++) d |= a[i] ^ b[i];
    return d == 0;
}

int set_cloexec(int fd)
{
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 ? 0 : -1;
}

int set_nonblock(int fd, int on)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) == 0 ? 0 : -1;
}

int mkdir_p_at(int dirfd, const char *rel)
{
    char buf[JBSUP_PATH_MAX];
    size_t upto = 0;
    const char *p = rel;
    if (!*rel) return 0;
    while (*p) {
        const char *q = strchr(p, '/');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        if (n == 0 || n > 255) return -1;
        if (upto + n + 2 >= sizeof(buf)) return -1;
        if (upto) buf[upto++] = '/';
        memcpy(buf + upto, p, n);
        upto += n;
        buf[upto] = '\0';
        if (mkdirat(dirfd, buf, 0755) != 0 && errno != EEXIST) return -1;
        struct stat st;
        if (fstatat(dirfd, buf, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) return -1;
        if (!q) break;
        p = q + 1;
    }
    return 0;
}

int remove_children(int dirfd)
{
    int dupfd = dup(dirfd);
    if (dupfd < 0) return -1;
    DIR *d = fdopendir(dupfd);
    if (!d) {
        close(dupfd);
        return -1;
    }
    int rc = 0;
    struct dirent *e;
    while (!rc && (e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        struct stat st;
        if (fstatat(dirfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            rc = -1;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dirfd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0) {
                rc = -1;
                break;
            }
            rc = remove_children(sub);
            close(sub);
            if (!rc && unlinkat(dirfd, e->d_name, AT_REMOVEDIR) != 0) rc = -1;
        } else if (unlinkat(dirfd, e->d_name, 0) != 0 && errno != ENOENT) {
            rc = -1;
        }
    }
    closedir(d);
    return rc;
}

int dir_is_empty(int dirfd, int *empty)
{
    int dupfd = dup(dirfd);
    if (dupfd < 0) return -1;
    DIR *d = fdopendir(dupfd);
    if (!d) {
        close(dupfd);
        return -1;
    }
    *empty = 1;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
            *empty = 0;
            break;
        }
    }
    closedir(d);
    return 0;
}

int read_file_all(const char *path, uint8_t **data, size_t *len, size_t max)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size > max) {
        close(fd);
        return -1;
    }
    size_t n = (size_t)st.st_size;
    uint8_t *buf = malloc(n + 1);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            free(buf);
            close(fd);
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);
    buf[n] = 0;
    *data = buf;
    *len = n;
    return 0;
}
