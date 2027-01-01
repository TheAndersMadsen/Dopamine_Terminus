/*
 * shim.c — the two-phase "p_ppid shim" exec route (B9 §5.3, kR/W only).
 *
 * Why: on 24B91034 Sandbox::hook..execve lets an untrusted image exec only
 * when the exec'ing process has p_ppid == 1. The supervisor is a child of
 * launchd, but a process it forks is a child of the supervisor. So the child
 * is forked and parked BEFORE exec; the KRW owner (the app, over the socket)
 * rewrites that child's proc.p_ppid (proc+0x20) to 1 with
 * krw_duo_patch_proc_ppid(); then the supervisor releases the child, which
 * execs. waitpid still works (it uses p_pptr, not p_ppid).
 *
 *   supervisor                     app (owns kR/W)
 *   --------                       --------------
 *   fork -> pid C
 *   C: read(go)   [parked]  <---- EXEC reply {pid=C, pending=1}
 *                                 kwrite(proc(C)+0x20 = 1)
 *   write(go)      <------------- EXEC_RELEASE
 *   C: execve(argv)
 *   waitpid(C)    -------------> reply {wait_status}
 */
#include "shim.h"

#include "exec.h"
#include "log.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void child_setup_stdio(int out_fd, int err_fd, int keep_fd)
{
    int in = open("/dev/null", O_RDONLY);
    if (in < 0) in = open("/dev/null", O_WRONLY);
    if (in >= 0) dup2(in, 0);
    if (out_fd >= 0) dup2(out_fd, 1);
    else {
        int n = open("/dev/null", O_WRONLY);
        if (n >= 0) dup2(n, 1);
    }
    if (err_fd >= 0) dup2(err_fd, 2);
    else dup2(1, 2);
    for (int fd = 3; fd < 1024; fd++) {
        if (fd != keep_fd) close(fd);
    }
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

static int child_env_needs_path(char *const envp[])
{
    for (size_t i = 0; envp && envp[i]; i++) {
        if (!strncmp(envp[i], "PATH=", 5)) return 0;
    }
    return 1;
}

int shim_begin(char *const argv[], char *const envp[], const char *cwd, int capture, shim_job *job,
               int *errnop, char *err, size_t errsz)
{
    memset(job, 0, sizeof(*job));
    job->pid = -1;
    job->go_w = job->err_r = job->out_r = job->err2_r = -1;
    *errnop = 0;
    if (!argv || !argv[0]) return JBSUP_E_INVAL;

    int go[2] = {-1, -1}, errp[2] = {-1, -1}, out[2] = {-1, -1}, err2[2] = {-1, -1};
    if (pipe(go) || pipe(errp)) goto pipe_fail;
    set_cloexec(go[0]);
    set_cloexec(go[1]);
    set_cloexec(errp[0]);
    set_cloexec(errp[1]);
    if (capture) {
        if (pipe(out) || pipe(err2)) goto pipe_fail;
    }

    /* Without a PATH the exec is by absolute path only; tools in the bootstrap
     * expect one. This does not add it for a caller that passes a PATH. */
    char *default_path = "PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    char *bare_env[2] = {default_path, NULL};
    if (!envp || !envp[0]) envp = bare_env;
    else if (child_env_needs_path(envp)) {
        size_t n = 0;
        while (envp[n]) n++;
        if (n + 2 > JBSUP_ENVP_MAX + 2) goto pipe_fail;
        char **merged = calloc(n + 2, sizeof(char *));
        if (!merged) goto pipe_fail;
        merged[0] = default_path;
        for (size_t i = 0; i < n; i++) merged[i + 1] = envp[i];
        envp = merged;
        /* leaked on purpose: the child gets a copy, the parent never frees
         * what it handed to fork(); it is at most a few hundred bytes per exec */
    }

    pid_t pid = fork();
    if (pid < 0) goto pipe_fail;
    if (pid == 0) {
        /* child: nothing of the supervisor survives, then park until release */
        int keep[4] = {go[0], errp[1], capture ? out[1] : -1, capture ? err2[1] : -1};
        for (int fd = 3; fd < 1024; fd++) {
            int k = 0;
            for (int i = 0; i < 4; i++) if (fd == keep[i]) k = 1;
            if (!k) close(fd);
        }
        close(go[1]);
        close(errp[0]);
        close(out[0]);
        close(err2[0]);
        char c = 0;
        ssize_t r;
        do {
            r = read(go[0], &c, 1);
        } while (r < 0 && errno == EINTR);
        close(go[0]);
        if (r != 1 || c != 'g') _exit(125);
        if (cwd && chdir(cwd)) {
            int e = errno;
            if (write_full(errp[1], &e, sizeof(e))) {}
            _exit(127);
        }
        child_setup_stdio(capture ? out[1] : -1, capture ? err2[1] : -1, errp[1]);
        child_reset_signals();
        execve(argv[0], argv, envp);
        int e = errno;
        if (write_full(errp[1], &e, sizeof(e))) {}
        _exit(127);
    }
    /* supervisor */
    close(go[0]);
    close(errp[1]);
    if (capture) {
        close(out[1]);
        close(err2[1]);
        set_nonblock(out[0], 1);
        set_nonblock(err2[0], 1);
        job->out_r = out[0];
        job->err2_r = err2[0];
    }
    set_nonblock(errp[0], 1);
    job->pid = pid;
    job->go_w = go[1];
    job->err_r = errp[0];
    log_line("shim: forked pid %d for %s (parked before exec)", (int)pid, argv[0]);
    return 0;

pipe_fail:
    *errnop = errno;
    if (err && errsz) snprintf(err, errsz, "pipe/fork: %s", strerror(errno));
    for (int i = 0; i < 2; i++) {
        if (go[i] >= 0) close(go[i]);
        if (errp[i] >= 0) close(errp[i]);
        if (out[i] >= 0) close(out[i]);
        if (err2[i] >= 0) close(err2[i]);
    }
    return JBSUP_E_EXEC_FAILED;
}

/* Polls the errno pipe. 1 = the child wrote an errno (execve failed),
 * 0 = nothing yet, -1 = EOF (the descriptor had CLOEXEC: exec succeeded). */
static int poll_exec_errno(int fd, int *errnop)
{
    uint8_t buf[4];
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - n);
        if (r > 0) {
            n += (size_t)r;
            if (n == sizeof(buf)) {
                int32_t v;
                memcpy(&v, buf, sizeof(v));
                *errnop = (int)v;
                return 1;
            }
            continue;
        }
        if (r == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
}

static void drain_nonblock(int fd, exec_capture *c)
{
    if (fd < 0) return;
    for (;;) {
        if (c->len + 65536 > c->cap) {
            if (c->cap >= 4 * 1024 * 1024) {
                uint8_t sink[65536];
                if (read(fd, sink, sizeof(sink)) <= 0) break;
                continue;
            }
            size_t ncap = c->cap ? c->cap * 2 : 65536;
            uint8_t *p = realloc(c->data, ncap);
            if (!p) break;
            c->data = p;
            c->cap = ncap;
        }
        ssize_t r = read(fd, c->data + c->len, c->cap - c->len);
        if (r > 0) {
            c->len += (size_t)r;
            continue;
        }
        break;
    }
}

int shim_release(shim_job *job, int cancel, int timeout_ms, int *wait_status, int *timed_out, int *exec_errno,
                 int *exec_done, exec_capture *capture)
{
    *wait_status = 0;
    *timed_out = 0;
    *exec_errno = 0;
    *exec_done = 0;
    capture->data = NULL;
    capture->len = 0;
    capture->cap = 0;
    if (job->pid < 0) return JBSUP_E_INVAL;
    if (job->go_w >= 0) {
        if (write_full(job->go_w, cancel ? "x" : "g", 1)) {
            close(job->go_w);
            job->go_w = -1;
            return JBSUP_E_IO;
        }
        close(job->go_w);
        job->go_w = -1;
    }
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    int got_status = 0;
    for (;;) {
        if (job->out_r >= 0) drain_nonblock(job->out_r, capture);
        if (job->err2_r >= 0) drain_nonblock(job->err2_r, capture);
        if (!*exec_done) {
            int e = poll_exec_errno(job->err_r, exec_errno);
            if (e != 0) *exec_done = 1;
        }
        int st = 0;
        pid_t r = waitpid(job->pid, &st, WNOHANG);
        if (r == job->pid) {
            *wait_status = st;
            got_status = 1;
            break;
        }
        if (r < 0 && errno != EINTR) {
            if (errno == ECHILD) {
                /* already reaped: caller asked twice */
                *wait_status = 0;
                break;
            }
            return JBSUP_E_IO;
        }
        if (now_ms() > deadline) {
            *timed_out = 1;
            break;
        }
        struct pollfd pfd[3];
        int n = 0;
        if (job->out_r >= 0) pfd[n].fd = job->out_r, pfd[n].events = POLLIN, n++;
        if (job->err2_r >= 0) pfd[n].fd = job->err2_r, pfd[n].events = POLLIN, n++;
        pfd[n].fd = job->err_r, pfd[n].events = POLLIN, n++;
        int pr = poll(pfd, (nfds_t)n, 50);
        if (pr < 0 && errno != EINTR) return JBSUP_E_IO;
    }
    if (!got_status) {
        /* timed out: the job stays intact (pipes open, child running) so that
         * a later WAIT can finish it. */
        return JBSUP_E_TIMEOUT;
    }
    /* final drain, then everything closes */
    if (job->out_r >= 0) {
        drain_nonblock(job->out_r, capture);
        close(job->out_r);
        job->out_r = -1;
    }
    if (job->err2_r >= 0) {
        drain_nonblock(job->err2_r, capture);
        close(job->err2_r);
        job->err2_r = -1;
    }
    if (!*exec_done) {
        int e = poll_exec_errno(job->err_r, exec_errno);
        if (e != 0) *exec_done = 1;
    }
    close(job->err_r);
    job->err_r = -1;
    return 0;
}

void shim_abandon(shim_job *job)
{
    if (job->go_w >= 0) {
        close(job->go_w);
        job->go_w = -1;
    }
    if (job->out_r >= 0) close(job->out_r);
    if (job->err2_r >= 0) close(job->err2_r);
    if (job->err_r >= 0) close(job->err_r);
    job->out_r = job->err2_r = job->err_r = -1;
    job->pid = -1;
}
