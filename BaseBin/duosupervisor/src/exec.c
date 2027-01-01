#include "exec.h"

#include "util.h"
#include "watch.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CAPTURE_MAX (1024 * 1024)

static const char *const kDefaultEnv[] = {
    "PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/var/root",
    "TMPDIR=/var/tmp",
    "CFFIXED_USER_HOME=/var/root",
    "USER=root",
    "LOGNAME=root",
    "SHELL=/var/jb/bin/sh",
    "TERM=xterm-256color",
    "DEBIAN_FRONTEND=noninteractive",
    "NO_COLOR=1",
    "LANG=en_US.UTF-8",
    NULL,
};

char *const *exec_default_env(void)
{
    return (char *const *)kDefaultEnv;
}

static void child_setup_stdio(const exec_io *io)
{
    int in = io->in_fd >= 0 ? io->in_fd : open("/dev/null", O_RDONLY);
    int out = io->out_fd >= 0 ? io->out_fd : open("/dev/null", O_WRONLY);
    int err = io->err_fd >= 0 ? io->err_fd : out;
    if (in >= 0) dup2(in, 0);
    if (out >= 0) dup2(out, 1);
    if (err >= 0) dup2(err, 2);
    /* close every original descriptor above 2 (dup2 copies stay) */
    if (in > 2) close(in);
    if (out > 2) close(out);
    if (err > 2 && err != out) close(err);
}

static void child_reset_signals(void)
{
    sigset_t set;
    sigemptyset(&set);
    sigprocmask(SIG_SETMASK, &set, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    for (int s = 1; s < 32; s++) {
        if (s == SIGKILL || s == SIGSTOP) continue;
        sigaction(s, &sa, NULL);
    }
}

static void close_io(const exec_io *io)
{
    if (io->in_fd >= 0) close(io->in_fd);
    if (io->out_fd >= 0) close(io->out_fd);
    if (io->err_fd >= 0 && io->err_fd != io->out_fd) close(io->err_fd);
}

static int exec_direct(char *const argv[], char *const envp[], const exec_io *io, pid_t *pid,
                       int *errnop, char *err, size_t errsz)
{
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&attr);
    short flags = POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK;
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    posix_spawnattr_setflags(&attr, flags);
    sigset_t empty, defaults;
    sigemptyset(&empty);
    sigfillset(&defaults);
    posix_spawnattr_setsigmask(&attr, &empty);
    posix_spawnattr_setsigdefault(&attr, &defaults);
    int r = 0;
    if (io->in_fd >= 0) r = posix_spawn_file_actions_adddup2(&fa, io->in_fd, 0);
    else r = posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    if (!r) {
        if (io->out_fd >= 0) r = posix_spawn_file_actions_adddup2(&fa, io->out_fd, 1);
        else r = posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    }
    if (!r) {
        if (io->err_fd >= 0) r = posix_spawn_file_actions_adddup2(&fa, io->err_fd, 2);
        else r = posix_spawn_file_actions_adddup2(&fa, 1, 2);
    }
    /* Working directory. iOS has no posix_spawn_file_actions_addchdir_np (the
     * SDK marks it unavailable; it exists on macOS 10.15+ and glibc 2.29+
     * only), so the child gets it the one portable way: this process changes
     * its own directory for the duration of posix_spawn, which the child
     * inherits, and puts it back before anything else happens. That is safe
     * here: the server runs one request at a time and the watch thread uses
     * no relative path. A directory that cannot be saved or entered is
     * reported before anything is spawned. */
    int saved_cwd = -1, dir_failed = 0;
    if (!r && io->cwd) {
        saved_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (saved_cwd < 0) {
            dir_failed = 1;
            r = errno ? errno : ENOENT;
        } else if (chdir(io->cwd) != 0) {
            dir_failed = 1;
            r = errno ? errno : ENOENT;
            close(saved_cwd);
            saved_cwd = -1;
        }
    }
    if (!r) {
        pid_t p = 0;
        r = posix_spawn(&p, argv[0], &fa, &attr, argv, envp);
        if (r == 0) *pid = p;
    }
    if (saved_cwd >= 0) {
        fchdir(saved_cwd);
        close(saved_cwd);
    }
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);
    if (r) {
        *errnop = r;
        if (err && errsz) {
            if (dir_failed) snprintf(err, errsz, "cannot enter working directory %s: %s", io->cwd, strerror(r));
            else snprintf(err, errsz, "posix_spawn %s failed: %s", argv[0], strerror(r));
        }
        return (r == EPERM && !dir_failed) ? JBSUP_E_NOT_LAUNCHD_PARENT : JBSUP_E_EXEC_FAILED;
    }
    return 0;
}

static int exec_orphan(char *const argv[], char *const envp[], const exec_io *io, pid_t *pid, int *slot,
                       int *errfd, int *errnop, char *err, size_t errsz)
{
    int notify[2], go[2], errpipe[2];
    if (pipe(notify) || pipe(go) || pipe(errpipe)) {
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "pipe: %s", strerror(errno));
        close_io(io);
        return JBSUP_E_EXEC_FAILED;
    }
    for (int i = 0; i < 2; i++) {
        set_cloexec(notify[i]);
        set_cloexec(go[i]);
        set_cloexec(errpipe[i]);
    }
    pid_t m = fork();
    if (m < 0) {
        *errnop = errno;
        if (err && errsz) snprintf(err, errsz, "fork: %s", strerror(errno));
        close_io(io);
        return JBSUP_E_EXEC_FAILED;
    }
    if (m == 0) {
        /* M: fork J and exit at once so that J is adopted by launchd. */
        close(notify[0]);
        close(go[0]);
        close(errpipe[0]);
        pid_t j = fork();
        if (j != 0) _exit(j < 0 ? 127 : 0);
        /* J */
        pid_t mp = getppid();
        char pb[32];
        int n = snprintf(pb, sizeof(pb), "%d\n", (int)getpid());
        if (write_full(notify[1], pb, (size_t)n)) _exit(126);
        close(notify[1]);
        char c = 0;
        ssize_t r;
        do {
            r = read(go[1], &c, 1);
        } while (r < 0 && errno == EINTR);
        close(go[1]);
        if (r != 1 || c != 'g') _exit(126);
        /* M is exiting; wait until the kernel has reparented us. */
        for (int i = 0; i < 500 && getppid() == mp; i++) msleep(10);
        if (getppid() == mp) {
            int e = ECHILD;
            write_full(errpipe[1], &e, sizeof(e));
            _exit(126);
        }
        msleep(20);
        child_setup_stdio(io);
        if (io->cwd && chdir(io->cwd)) {
            int e = errno;
            write_full(errpipe[1], &e, sizeof(e));
            _exit(127);
        }
        child_reset_signals();
        execve(argv[0], argv, envp);
        int e = errno;
        write_full(errpipe[1], &e, sizeof(e));
        _exit(127);
    }
    /* supervisor */
    close_io(io);
    close(notify[1]);
    close(go[1]);
    close(errpipe[1]);
    char pb[32];
    size_t n = 0;
    int rc = 0;
    while (n + 1 < sizeof(pb) && rc == 0) {
        rc = read_full(notify[0], pb + n, 1, 5000);
        if (rc == 0 && pb[n++] == '\n') break;
    }
    close(notify[0]);
    int st = 0;
    while (waitpid(m, &st, 0) < 0 && errno == EINTR) {}
    if (rc) {
        close(go[0]);
        close(errpipe[0]);
        *errnop = ECHILD;
        if (err && errsz) snprintf(err, errsz, "orphan helper did not report (fork failed?)");
        return JBSUP_E_EXEC_FAILED;
    }
    pb[n - 1] = '\0';
    pid_t j = (pid_t)atoi(pb);
    int s = watch_add(j);
    *errfd = errpipe[0];
    set_nonblock(errpipe[0], 1);
    if (write_full(go[0], "g", 1)) {
        close(go[0]);
        watch_release(s);
        close(errpipe[0]);
        *errfd = -1;
        *errnop = EPIPE;
        if (err && errsz) snprintf(err, errsz, "orphan handshake failed");
        return JBSUP_E_EXEC_FAILED;
    }
    close(go[0]);
    *pid = j;
    *slot = s;
    return 0;
}

int exec_tool(char *const argv[], char *const envp[], const exec_io *io, int route,
              pid_t *pid, int *slot, int *errfd, int *errnop, char *err, size_t errsz)
{
    *slot = -1;
    *errfd = -1;
    *errnop = 0;
    if (!argv || !argv[0]) return JBSUP_E_INVAL;
    if (route == ROUTE_DIRECT) return exec_direct(argv, envp, io, pid, errnop, err, errsz);
    return exec_orphan(argv, envp, io, pid, slot, errfd, errnop, err, errsz);
}

int exec_wait(int route, pid_t pid, int slot, int timeout_ms, int *status, int *known)
{
    if (route == ROUTE_ORPHAN) return watch_wait(slot, timeout_ms, status, known) == 0 ? 0 : -1;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            *status = st;
            *known = 1;
            return 0;
        }
        if (r < 0 && errno != EINTR) return -2;
        if (now_ms() > deadline) return -1;
        msleep(20);
    }
}

int exec_drain(int fd, exec_capture *out, int timeout_ms)
{
    out->data = NULL;
    out->len = 0;
    size_t cap = 16384;
    out->data = malloc(cap);
    if (!out->data) {
        close(fd);
        return -2;
    }
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    int rc = 0;
    set_nonblock(fd, 1);
    for (;;) {
        if (out->len == cap) {
            if (cap >= CAPTURE_MAX) {
                /* discard the rest */
                uint8_t sink[4096];
                while (!read_full(fd, sink, 1, 200)) {}
                rc = 0;
                break;
            }
            cap *= 2;
            uint8_t *p = realloc(out->data, cap);
            if (!p) {
                rc = -2;
                break;
            }
            out->data = p;
        }
        ssize_t n = read(fd, out->data + out->len, cap - out->len);
        if (n > 0) {
            out->len += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int r = poll(&pfd, 1, 500);
            if (r < 0 && errno != EINTR) {
                rc = -2;
                break;
            }
            if (now_ms() > deadline) {
                rc = -1;
                break;
            }
            continue;
        }
        rc = -2;
        break;
    }
    close(fd);
    return rc;
}

void exec_capture_free(exec_capture *c)
{
    free(c->data);
    c->data = NULL;
    c->len = 0;
}
