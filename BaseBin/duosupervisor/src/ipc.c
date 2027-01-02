/*
 * ipc.c — the supervisor's socket server: AF_UNIX listeners (/tmp before the
 * bootstrap, /private/var/jb/run after), token + peer-uid authentication,
 * one request at a time per connection, and the EXEC job table that makes
 * the two-phase p_ppid shim work (EXEC -> app rewrites p_ppid -> EXEC_RELEASE).
 */
#include "ipc.h"

#include "exec.h"
#include "fileops.h"
#include "log.h"
#include "protocol.h"
#include "sha256.h"
#include "shim.h"
#include "stage.h"
#include "util.h"
#include "watch.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONN 8
#define MAX_JOBS 64
#define EXEC_RELEASE_MS 3000
#define EXEC_WAIT_MS 120000
#define AUTH_WINDOW_MS 10000

enum { ROUTE_SHIM = 3 };

typedef struct {
    int used;
    int route;
    pid_t pid;
    int slot; /* ORPHAN watcher slot */
    shim_job shim;
    int done;
    int status_known;
    int status;
    int exec_done;   /* SHIM: exec outcome known   */
    int exec_failed; /* SHIM: execve failed        */
    int exec_errno;
    int out_fd, err_fd; /* DIRECT/ORPHAN capture pipes */
    exec_capture cap;
    uint64_t started;
} job_t;

typedef struct {
    int fd;
    int authed;
    uid_t uid;
    pid_t pid;
    int pending_job; /* index of a SHIM job awaiting EXEC_RELEASE, -1 = none */
} conn_t;

static struct {
    const jbsup_config *cfg;
    uint8_t token[JBSUP_TOKEN_BYTES];
    int have_token;
    int lfd, lfd_jb;
    int running;
    uint32_t caps;
    int staged, verified, marked;
    int rootfd;
    job_t jobs[MAX_JOBS];
    conn_t conns[MAX_CONN];
    uint64_t started;
    time_t callback_mtime;
    off_t callback_seen;
    unsigned callback_failures;
    char callback_path[JBSUP_PATH_MAX];
    char list_path[JBSUP_PATH_MAX * 2];
    unsigned auth_failures;
} g;

/* ------------------------------------------------------------------ caps */

static uint32_t caps_now(void)
{
    uint32_t c = JBSUP_CAP_SHIM_EXEC;
    if (g.cfg->allow_orphan) c |= JBSUP_CAP_ORPHAN_EXEC;
    if (g.staged) c |= JBSUP_CAP_STAGED;
    if (g.verified) c |= JBSUP_CAP_VERIFIED;
    if (g.marked) c |= JBSUP_CAP_MARKED;
    if (g.lfd_jb >= 0) c |= JBSUP_CAP_SOCK_JB;
    if (getuid() == 0 && geteuid() == 0) c |= JBSUP_CAP_ROOT;
    if (getppid() == 1) c |= JBSUP_CAP_LAUNCHD_CHILD;
    if (g.have_token) c |= JBSUP_CAP_TOKEN;
    return c;
}

/* ------------------------------------------------------------- helpers */

static int make_listener(const char *path)
{
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_cloexec(fd);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
#ifdef __APPLE__
    un.sun_len = sizeof(un); /* Darwin sockaddr_un carries its length */
#endif
    un.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(un.sun_path)) {
        close(fd);
        return -1;
    }
    s_strlcpy(un.sun_path, path, sizeof(un.sun_path));
    if (bind(fd, (struct sockaddr *)&un, sizeof(un)) || listen(fd, 8) || chmod(path, 0666)) {
        log_line("listener %s: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    log_line("listening on %s", path);
    return fd;
}

static int send_reply(conn_t *c, uint16_t type, int32_t status, jbs_buf *b, uint32_t seq)
{
    uint8_t hdr[JBSUP_HEADER_SIZE];
    jbs_hdr_encode(hdr, type, b ? (uint32_t)b->len : 0, 0, seq, status);
    if (write_full(c->fd, hdr, sizeof(hdr))) return -1;
    if (b && b->len && write_full(c->fd, b->data, b->len)) return -1;
    return 0;
}

static int reply_error(conn_t *c, uint16_t type, int32_t status, const char *text, uint32_t seq)
{
    jbs_buf b;
    jbs_buf_init(&b, 256);
    jbs_buf_str(&b, text ? text : "");
    int rc = send_reply(c, type, status, &b, seq);
    jbs_buf_free(&b);
    return rc;
}

static void close_conn(conn_t *c)
{
    if (c->fd < 0) return;
    if (c->pending_job >= 0) {
        job_t *j = &g.jobs[c->pending_job];
        if (!j->done && j->route == ROUTE_SHIM) {
            pid_t pid = j->pid;
            shim_abandon(&j->shim);
            if (pid > 0) kill(pid, SIGKILL);
            while (waitpid(pid, NULL, WNOHANG) < 0 && errno == EINTR) {}
            j->used = 0;
            log_line("client left with a parked child %d; killed", (int)pid);
        }
    }
    close(c->fd);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->pending_job = -1;
}

/* ------------------------------------------------------------- jobs */

static int job_new(int route, pid_t pid, int slot)
{
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g.jobs[i].used) continue;
        memset(&g.jobs[i], 0, sizeof(g.jobs[i]));
        g.jobs[i].used = 1;
        g.jobs[i].route = route;
        g.jobs[i].pid = pid;
        g.jobs[i].slot = slot;
        g.jobs[i].out_fd = g.jobs[i].err_fd = -1;
        g.jobs[i].started = now_ms();
        return i;
    }
    return -1;
}

static job_t *job_find(pid_t pid)
{
    if (pid <= 0) return NULL;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g.jobs[i].used && g.jobs[i].pid == pid) return &g.jobs[i];
    }
    return NULL;
}

static void job_free(job_t *j)
{
    if (j->route == ROUTE_ORPHAN && j->slot >= 0) watch_release(j->slot);
    exec_capture_free(&j->cap);
    if (j->out_fd >= 0) close(j->out_fd);
    if (j->err_fd >= 0) close(j->err_fd);
    j->used = 0;
}

/* Collects what a finished DIRECT/ORPHAN child left in its capture pipes.
 * Must run for every path that marks such a job done: the output lives only
 * in these pipes, and job_free closes them. exec_drain bounds itself (5 s per
 * pipe), so a grandchild that keeps the write end open cannot hang us. */
static void job_drain_capture(job_t *j)
{
    if (j->out_fd < 0) return;
    exec_capture o1, o2;
    exec_drain(j->out_fd, &o1, 5000);
    j->out_fd = -1;
    exec_drain(j->err_fd, &o2, 5000);
    j->err_fd = -1;
    j->cap.data = o1.data;
    j->cap.len = o1.len;
    if (o2.len) {
        uint8_t *p = realloc(j->cap.data, j->cap.len + o2.len);
        if (p) {
            j->cap.data = p;
            memcpy(j->cap.data + j->cap.len, o2.data, o2.len);
            j->cap.len += o2.len;
        }
    }
    free(o2.data);
}

/* Reaps exited children so that WAIT and the status sweep are cheap. */
static void jobs_sweep(void)
{
    for (int i = 0; i < MAX_JOBS; i++) {
        job_t *j = &g.jobs[i];
        if (!j->used || j->done || j->route == ROUTE_ORPHAN) continue;
        int st = 0;
        pid_t r = waitpid(j->pid, &st, WNOHANG);
        if (r == j->pid) {
            j->done = 1;
            j->status = st;
            j->status_known = 1;
            /* A DIRECT child's captured output would be lost here: wait_job
             * returns early for a job that is already done. Found by the
             * "direct with cwd" host test, which was the first to ask for
             * DIRECT + CAPTURE + WAIT. */
            job_drain_capture(j);
            if (j->route == ROUTE_SHIM && j->shim.go_w < 0) {
                /* the exec outcome is final; close what is left */
                int ws, to, ee, ed;
                exec_capture tmp;
                shim_release(&j->shim, 0, 0, &ws, &to, &ee, &ed, &tmp);
                if (!j->exec_done && ed) {
                    j->exec_done = 1;
                    j->exec_failed = ee != 0;
                    j->exec_errno = ee;
                }
                exec_capture_free(&tmp);
            }
        }
    }
}

static int wait_job(job_t *j, int timeout_ms, int *status, int *known, int *timed_out)
{
    *timed_out = 0;
    if (j->done) {
        *status = j->status;
        *known = j->status_known;
        return 0;
    }
    if (j->route == ROUTE_SHIM) {
        int ws = 0, to = 0, ee = 0, ed = 0;
        exec_capture tmp;
        int rc = shim_release(&j->shim, 0, timeout_ms, &ws, &to, &ee, &ed, &tmp);
        if (ed) {
            j->exec_done = 1;
            j->exec_failed = ee != 0;
            j->exec_errno = ee;
        }
        /* merge captured output */
        if (tmp.len) {
            uint8_t *p = realloc(j->cap.data, j->cap.len + tmp.len);
            if (p) {
                j->cap.data = p;
                memcpy(j->cap.data + j->cap.len, tmp.data, tmp.len);
                j->cap.len += tmp.len;
            }
        }
        exec_capture_free(&tmp);
        if (rc == JBSUP_E_TIMEOUT) {
            *timed_out = 1;
            return -1;
        }
        j->done = 1;
        j->status = ws;
        j->status_known = 1;
        *status = ws;
        *known = 1;
        return 0;
    }
    int r = exec_wait(j->route, j->pid, j->slot, timeout_ms, status, known);
    if (r == -1) {
        *timed_out = 1;
        return -1;
    }
    if (r == -2) return -2;
    j->done = 1;
    j->status = *status;
    j->status_known = *known;
    job_drain_capture(j);
    return 0;
}

static void wait_reply(conn_t *c, uint16_t type, job_t *j, int timed_out, int rc, uint32_t seq)
{
    jbs_buf b;
    jbs_buf_init(&b, j->cap.len + 64);
    jbs_buf_u32(&b, (uint32_t)(rc == -2 ? ECHILD : (j->exec_failed ? j->exec_errno : 0)));
    jbs_buf_s32(&b, j->status_known ? j->status : -1);
    jbs_buf_u8(&b, (uint8_t)(timed_out ? 1 : 0));
    jbs_buf_blob(&b, j->cap.data, j->cap.len);
    send_reply(c, type, rc == -2 ? JBSUP_E_IO : JBSUP_OK, &b, seq);
    jbs_buf_free(&b);
}

/* ---------------------------------------------------------- requests */

static void do_auth(conn_t *c, jbs_reader *r, uint32_t seq)
{
    uint8_t token[JBSUP_TOKEN_BYTES];
    uint32_t uid = 0, proto = 0;
    if (jbs_r_raw32(r, token)) return (void)reply_error(c, JBSUP_MSG_AUTH, JBSUP_E_INVAL, "malformed AUTH", seq);
    uid = jbs_r_u32(r);
    proto = jbs_r_u32(r);
    (void)uid;
    if (!g.have_token) return (void)reply_error(c, JBSUP_MSG_AUTH, JBSUP_E_AUTH, "no token file", seq);
    if (!token_equal(token, g.token)) {
        g.auth_failures++;
        log_line("auth: bad token from uid %d pid %d", (int)c->uid, (int)c->pid);
        return (void)reply_error(c, JBSUP_MSG_AUTH, JBSUP_E_AUTH, "bad token", seq);
    }
    if (c->uid != 0) {
        int ok = 0;
        const char *p = g.cfg->allow_uids && g.cfg->allow_uids[0] ? g.cfg->allow_uids : "0,501";
        while (*p) {
            char *end;
            unsigned long v = strtoul(p, &end, 10);
            if (end != p && (uid_t)v == c->uid) ok = 1;
            p = *end == ',' ? end + 1 : end;
            if (!*p || end == p) break;
        }
        if (!ok) {
            g.auth_failures++;
            log_line("auth: uid %d is not allowed", (int)c->uid);
            return (void)reply_error(c, JBSUP_MSG_AUTH, JBSUP_E_AUTH, "peer uid not allowed", seq);
        }
    }
    c->authed = 1;
    jbs_buf b;
    jbs_buf_init(&b, 64);
    jbs_buf_u32(&b, JBSUP_VERSION);
    jbs_buf_u32(&b, proto);
    send_reply(c, JBSUP_MSG_AUTH, JBSUP_OK, &b, seq);
    jbs_buf_free(&b);
    log_line("auth: ok uid=%d pid=%d", (int)c->uid, (int)c->pid);
}

static void hello_payload(jbs_buf *b)
{
    jbs_buf_u32(b, JBSUP_VERSION);
    jbs_buf_s32(b, (int32_t)getpid());
    jbs_buf_u32(b, (uint32_t)getuid());
    jbs_buf_u32(b, caps_now());
    jbs_buf_str(b, g.cfg->root);
    jbs_buf_str(b, g.cfg->socket_path);
}

static void do_about(conn_t *c, uint32_t seq)
{
    char line[512];
    jbs_buf b;
    jbs_buf_init(&b, 2048);
#define KV(fmt, ...)                                          \
    do {                                                      \
        snprintf(line, sizeof(line), fmt "\n", __VA_ARGS__); \
        jbs_buf_blob(&b, line, strlen(line));                 \
    } while (0)
#define KVL(text) jbs_buf_blob(&b, text "\n", sizeof(text))
    KV("duosupervisor=%u", JBSUP_VERSION);
    KV("pid=%d ppid=%d uid=%d euid=%d gid=%d", (int)getpid(), (int)getppid(), (int)getuid(), (int)geteuid(), (int)getgid());
    KV("launchd_child=%d", getppid() == 1 ? 1 : 0);
    KV("root=%s", g.cfg->root);
    KV("staged=%d verified=%d marked=%d", g.staged, g.verified, g.marked);
    KV("caps=0x%08x", caps_now());
    KV("socket=%s", g.cfg->socket_path);
    KV("socket_jb=%s", g.lfd_jb >= 0 ? g.cfg->socket_jb_path : "(not yet)");
    KV("proof=%s", g.caps & JBSUP_CAP_PROOF ? JBSUP_PROOF_PATH : "(not written)");
    KV("exec_routes=shim(two-phase p_ppid, depth 1) direct(diagnostic, expect EPERM) orphan(%s)",
       g.cfg->allow_orphan ? "enabled, untested on the Duo" : "disabled");
    KVL("depth=1: a tool's own children are denied by the Sandbox exec hook (B9 section 2)");
    KVL("blessing=unavailable: the AMFI identity byte is in a read-only zone and needs _zalloc_ro_mut (no kernel call from RemoteCall)");
    KVL("dpkg_apt=blocked until a true SPTM bypass (depth-2 exec; library validation of ad-hoc dylibs untested)");
    KVL("tweaks=not available (ElleKit needs a trust cache)");
    KV("auth_failures=%u", g.auth_failures);
    KV("uptime_s=%llu", (unsigned long long)((now_ms() - g.started) / 1000));
#undef KV
    send_reply(c, JBSUP_MSG_ABOUT, JBSUP_OK, &b, seq);
    jbs_buf_free(&b);
}

static void ensure_rootfd(void)
{
    if (g.rootfd >= 0) return;
    char err[256];
    if (stage_open_root(g.cfg->root, 1, &g.rootfd, err, sizeof(err))) {
        g.rootfd = -1;
        log_line("root %s: %s", g.cfg->root, err);
    }
}

static void try_jb_listener(void)
{
    if (g.lfd_jb >= 0 || !g.cfg->socket_jb_path) return;
    char dir[JBSUP_PATH_MAX];
    s_strlcpy(dir, g.cfg->socket_jb_path, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    *slash = '\0';
    mkdir(dir, 0755);
    struct stat st;
    if (stat(dir, &st) || !S_ISDIR(st.st_mode)) return;
    g.lfd_jb = make_listener(g.cfg->socket_jb_path);
}

static void do_stage(conn_t *c, jbs_reader *r, uint32_t seq)
{
    char tar[JBSUP_PATH_MAX * 2], list[JBSUP_PATH_MAX * 2], first[JBSUP_PATH_MAX * 2];
    uint8_t sha[JBSUP_SHA256_BYTES];
    if (!jbs_r_str(r, tar, sizeof(tar)) || jbs_r_raw32(r, sha) || !jbs_r_str(r, list, sizeof(list))) {
        return (void)reply_error(c, JBSUP_MSG_STAGE_BOOTSTRAP, JBSUP_E_INVAL, "malformed STAGE_BOOTSTRAP", seq);
    }
    uint32_t flags = jbs_r_u32(r);
    int dryrun = (flags & JBSUP_STAGE_DRYRUN) != 0;
    ensure_rootfd();
    if (g.rootfd < 0) return (void)reply_error(c, JBSUP_MSG_STAGE_BOOTSTRAP, JBSUP_E_IO, "cannot open the root", seq);
    if ((flags & JBSUP_STAGE_FORCE) && !dryrun) {
        char err[256];
        if (remove_children(g.rootfd)) log_line("stage: could not empty the root: %s", err);
    }
    jbs_tar_stats stats;
    stage_result res;
    char err[512];
    err[0] = 0;
    int rc = stage_bootstrap(g.rootfd, tar, list, sha, dryrun, &stats, &res, err, sizeof(err));
    if (!dryrun && rc == 0) {
        g.staged = 1;
        s_strlcpy(g.list_path, list, sizeof(g.list_path));
        g.verified = res.mismatches == 0;
        int present = 0;
        stage_marker(g.rootfd, -1, &present);
        g.marked = present;
        log_line("stage: %u files, %u dirs, %u symlinks, %u mismatches", stats.files, stats.dirs, stats.symlinks,
                 res.mismatches);
        /* a forced re-stage removed the tree the second listener lived in */
        if (g.lfd_jb >= 0 && access(g.cfg->socket_jb_path, F_OK) != 0) {
            close(g.lfd_jb);
            g.lfd_jb = -1;
        }
        try_jb_listener();
    }
    s_strlcpy(first, res.first_mismatch, sizeof(first));
    jbs_buf b;
    jbs_buf_init(&b, 1024);
    jbs_buf_u32(&b, flags);
    jbs_buf_u32(&b, stats.members);
    jbs_buf_u32(&b, stats.files);
    jbs_buf_u32(&b, stats.dirs);
    jbs_buf_u32(&b, stats.symlinks);
    jbs_buf_u32(&b, res.mismatches);
    jbs_buf_u64(&b, stats.bytes);
    jbs_buf_str(&b, first);
    jbs_buf_str(&b, err);
    send_reply(c, JBSUP_MSG_STAGE_BOOTSTRAP, rc == 0 ? JBSUP_OK : rc, &b, seq);
    jbs_buf_free(&b);
}

static int decode_argv(jbs_reader *r, uint32_t max, char *store[], char *buf, size_t bufsz, uint32_t *count)
{
    uint32_t n = jbs_r_u32(r);
    if (n > max) return -1;
    size_t off = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (off + 2 >= bufsz) return -1;
        const char *s = jbs_r_str(r, buf + off, bufsz - off);
        if (!s) return -1;
        store[i] = buf + off;
        off += strlen(s) + 1;
    }
    store[n] = NULL;
    *count = n;
    return 0;
}

static void do_exec(conn_t *c, jbs_reader *r, uint32_t seq)
{
    static char argv_buf[32 * 1024];
    static char envp_buf[32 * 1024];
    static char cwd[JBSUP_PATH_MAX * 2];
    char *argv[JBSUP_ARGV_MAX + 1], *envp[JBSUP_ENVP_MAX + 1];
    uint32_t argc = 0, envc = 0;
    uint32_t flags = jbs_r_u32(r);
    if (decode_argv(r, JBSUP_ARGV_MAX, argv, argv_buf, sizeof(argv_buf), &argc) || argc == 0 ||
        decode_argv(r, JBSUP_ENVP_MAX, envp, envp_buf, sizeof(envp_buf), &envc) || !jbs_r_str(r, cwd, sizeof(cwd))) {
        return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_INVAL, "malformed EXEC", seq);
    }
    int route = (flags & JBSUP_EXEC_DIRECT) ? ROUTE_DIRECT : (flags & JBSUP_EXEC_SELF) ? ROUTE_SELF
             : (flags & JBSUP_EXEC_ORPHAN) ? ROUTE_ORPHAN : ROUTE_SHIM;
    int capture = (flags & JBSUP_EXEC_CAPTURE) != 0;
    if (route == ROUTE_ORPHAN && !g.cfg->allow_orphan) {
        return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_NOT_SUPPORTED, "orphan route disabled", seq);
    }

    if (route == ROUTE_SELF) {
        /* The "container" profile denies process-fork (Duo, 24B91034, 14:47
         * run), so the two-phase shim can never park a child. This process is
         * itself a launchd child: exec in place and the hook's p_ppid rule
         * holds. The reply leaves first; the listeners are close-on-exec. */
        char outpath[JBSUP_PATH_MAX * 2];
        if (!jbs_r_str(r, outpath, sizeof(outpath)) || !outpath[0]) {
            return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_INVAL, "in-place exec needs an output path", seq);
        }
        log_line("exec: route=%d (in place, no fork) %s", route, argv[0]);
        int fd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int openErrno = errno;
        jbs_buf b;
        jbs_buf_init(&b, 96);
        jbs_buf_s32(&b, (int32_t)getpid());
        jbs_buf_u32(&b, 0);
        jbs_buf_u8(&b, 0);
        jbs_buf_str(&b, fd < 0 ? strerror(openErrno) : "");
        send_reply(c, JBSUP_MSG_EXEC, fd < 0 ? JBSUP_E_IO : JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        if (fd < 0) return;
        if (cwd[0]) (void)chdir(cwd);
        if (g.cfg->pid_file) unlink(g.cfg->pid_file);
        for (int x = 3; x < 1024; x++) {
            if (x != fd) close(x);
        }
        dup2(fd, 1);
        if (fd != 2) {
            dup2(fd, 2);
            if (fd > 2) close(fd);
        }
        int in = open("/dev/null", O_RDONLY);
        if (in >= 0) {
            dup2(in, 0);
            if (in > 2) close(in);
        }
        sigset_t set;
        sigemptyset(&set);
        sigprocmask(SIG_SETMASK, &set, NULL);
        execve(argv[0], argv, envc ? envp : exec_default_env());
        int execErrno = errno;
        dprintf(1, "duosupervisor: execve %s failed: %s\n", argv[0], strerror(execErrno));
        return;
    }
    log_line("exec: route=%d %s%s", route, argv[0], (flags & JBSUP_EXEC_WAIT) ? " (wait)" : "");

    if (route == ROUTE_SHIM) {
        if (c->pending_job >= 0 && !g.jobs[c->pending_job].done) {
            return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_BUSY, "a parked child awaits EXEC_RELEASE", seq);
        }
        int slot = job_new(ROUTE_SHIM, -1, -1);
        if (slot < 0) return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_BUSY, "job table full", seq);
        job_t *j = &g.jobs[slot];
        int errnop = 0;
        char err[256];
        int rc = shim_begin(argv, envc ? envp : NULL, cwd[0] ? cwd : NULL, capture, &j->shim, &errnop, err, sizeof(err));
        if (rc) {
            j->used = 0;
            return (void)reply_error(c, JBSUP_MSG_EXEC, rc, err, seq);
        }
        j->pid = j->shim.pid;
        c->pending_job = slot;
        jbs_buf b;
        jbs_buf_init(&b, 64);
        jbs_buf_s32(&b, (int32_t)j->pid);
        jbs_buf_u32(&b, 0);
        jbs_buf_u8(&b, 1);
        jbs_buf_blob(&b, "", 0);
        send_reply(c, JBSUP_MSG_EXEC, JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        return;
    }

    /* DIRECT (diagnostic) and ORPHAN (untested): one shot */
    int out[2] = {-1, -1}, errp[2] = {-1, -1};
    if (capture) {
        if (pipe(out) || pipe(errp)) capture = 0;
    }
    exec_io io = {.in_fd = -1, .out_fd = out[1], .err_fd = errp[1], .cwd = cwd[0] ? cwd : NULL};
    if (!capture) io.out_fd = io.err_fd = -1;
    pid_t pid = -1;
    int slot_w = -1, errfd = -1, errnop = 0;
    char err[256];
    int rc = exec_tool(argv, envc ? envp : exec_default_env(), &io, route, &pid, &slot_w, &errfd, &errnop, err, sizeof(err));
    if (capture) {
        close(out[1]);
        close(errp[1]);
    }
    if (rc) {
        if (capture) {
            close(out[0]);
            close(errp[0]);
        }
        if (errfd >= 0) close(errfd);
        if (slot_w >= 0) watch_release(slot_w);
        jbs_buf b;
        jbs_buf_init(&b, 128);
        jbs_buf_s32(&b, -1);
        jbs_buf_u32(&b, (uint32_t)errnop);
        jbs_buf_u8(&b, 0);
        jbs_buf_str(&b, err);
        send_reply(c, JBSUP_MSG_EXEC, rc, &b, seq);
        jbs_buf_free(&b);
        return;
    }
    int slot = job_new(route, pid, slot_w);
    if (slot < 0) {
        kill(pid, SIGKILL);
        return (void)reply_error(c, JBSUP_MSG_EXEC, JBSUP_E_BUSY, "job table full", seq);
    }
    g.jobs[slot].out_fd = capture ? out[0] : -1;
    g.jobs[slot].err_fd = capture ? errp[0] : -1;
    if (errfd >= 0) close(errfd);
    jbs_buf b;
    jbs_buf_init(&b, 128);
    jbs_buf_s32(&b, (int32_t)pid);
    jbs_buf_u8(&b, 0);
    jbs_buf_blob(&b, "", 0);
    send_reply(c, JBSUP_MSG_EXEC, JBSUP_OK, &b, seq);
    jbs_buf_free(&b);
    if (flags & JBSUP_EXEC_WAIT) {
        int status = 0, known = 0, timed_out = 0;
        int wr = wait_job(&g.jobs[slot], EXEC_WAIT_MS, &status, &known, &timed_out);
        wait_reply(c, JBSUP_MSG_WAIT, &g.jobs[slot], timed_out, wr, seq);
        if (!timed_out) job_free(&g.jobs[slot]);
    }
}

static void do_exec_release(conn_t *c, jbs_reader *r, uint16_t type, uint32_t seq)
{
    int32_t pid = jbs_r_s32(r);
    uint8_t cancel = jbs_r_u8(r);
    uint32_t timeout = jbs_r_u32(r);
    job_t *j = job_find(pid);
    if (!j || j->route != ROUTE_SHIM || j->done || j->shim.go_w < 0) {
        return (void)reply_error(c, type, JBSUP_E_NOT_FOUND, "no parked child with that pid", seq);
    }
    if (c->pending_job >= 0 && &g.jobs[c->pending_job] != j) {
        return (void)reply_error(c, type, JBSUP_E_AUTH, "that child belongs to another connection", seq);
    }
    c->pending_job = -1;
    int ws = 0, to = 0, ee = 0, ed = 0;
    exec_capture tmp;
    int rc = shim_release(&j->shim, cancel, timeout ? timeout : (type == JBSUP_MSG_EXEC_RELEASE_WAIT ? EXEC_WAIT_MS : EXEC_RELEASE_MS),
                          &ws, &to, &ee, &ed, &tmp);
    if (ed) {
        j->exec_done = 1;
        j->exec_failed = ee != 0;
        j->exec_errno = ee;
    }
    if (tmp.len) {
        uint8_t *p = realloc(j->cap.data, j->cap.len + tmp.len);
        if (p) {
            j->cap.data = p;
            memcpy(j->cap.data + j->cap.len, tmp.data, tmp.len);
            j->cap.len += tmp.len;
        }
    }
    exec_capture_free(&tmp);
    if (rc == JBSUP_E_TIMEOUT) {
        jbs_buf b;
        jbs_buf_init(&b, j->cap.len + 64);
        jbs_buf_u32(&b, (uint32_t)(j->exec_failed ? j->exec_errno : 0));
        jbs_buf_s32(&b, -1);
        jbs_buf_u8(&b, 1);
        jbs_buf_blob(&b, j->cap.data, j->cap.len);
        send_reply(c, type, JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        return;
    }
    j->done = 1;
    j->status = ws;
    j->status_known = 1;
    wait_reply(c, type, j, 0, rc, seq);
    job_free(j);
}

static void do_wait(conn_t *c, jbs_reader *r, uint32_t seq)
{
    int32_t pid = jbs_r_s32(r);
    uint32_t timeout = jbs_r_u32(r);
    job_t *j = job_find(pid);
    if (!j) return (void)reply_error(c, JBSUP_MSG_WAIT, JBSUP_E_NOT_FOUND, "unknown pid", seq);
    int status = 0, known = 0, timed_out = 0;
    int rc = wait_job(j, timeout ? timeout : EXEC_WAIT_MS, &status, &known, &timed_out);
    wait_reply(c, JBSUP_MSG_WAIT, j, timed_out, rc, seq);
    if (!timed_out) job_free(j);
}

static void do_fileop(conn_t *c, uint16_t type, jbs_reader *r, uint32_t seq)
{
    char p1[JBSUP_PATH_MAX * 2], p2[JBSUP_PATH_MAX * 2], err[256];
    int errnop = 0;
    int rc = JBSUP_E_INVAL;
    jbs_buf out;
    jbs_buf_init(&out, 1024);
    switch (type) {
    case JBSUP_MSG_FILE_WRITE: {
        const uint8_t *data;
        uint32_t len;
        uint64_t offset, written = 0;
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        uint32_t mode = jbs_r_u32(r);
        uint32_t uid = jbs_r_u32(r), gid = jbs_r_u32(r), flags = jbs_r_u32(r);
        offset = jbs_r_u64(r);
        if (jbs_r_blob(r, &data, &len)) break;
        rc = fo_write(p1, mode, (uid_t)uid, (gid_t)gid, flags, offset, data, len, &written, &errnop, err, sizeof(err));
        if (!rc) jbs_buf_u64(&out, written);
        break;
    }
    case JBSUP_MSG_FILE_READ: {
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        uint64_t offset = jbs_r_u64(r);
        uint32_t len = jbs_r_u32(r);
        uint32_t got = 0;
        uint8_t *buf = malloc(len ? len : 1);
        if (!buf) {
            rc = JBSUP_E_IO;
            break;
        }
        rc = fo_read(p1, offset, len, buf, &got, &errnop, err, sizeof(err));
        if (!rc) {
            jbs_buf_u64(&out, offset);
            jbs_buf_blob(&out, buf, got);
        }
        free(buf);
        break;
    }
    case JBSUP_MSG_FILE_STAT: {
        struct stat st;
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        rc = fo_stat(p1, &st, err, sizeof(err));
        if (!rc) {
            uint8_t kind = S_ISDIR(st.st_mode) ? 1 : S_ISLNK(st.st_mode) ? 2 : S_ISREG(st.st_mode) ? 0 : 3;
            jbs_buf_u8(&out, kind);
            jbs_buf_u32(&out, (uint32_t)(st.st_mode & 07777));
            jbs_buf_u32(&out, (uint32_t)st.st_uid);
            jbs_buf_u32(&out, (uint32_t)st.st_gid);
            jbs_buf_u64(&out, (uint64_t)st.st_size);
            jbs_buf_u64(&out, (uint64_t)st.st_mtime);
        }
        break;
    }
    case JBSUP_MSG_FILE_DELETE:
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        rc = fo_delete(p1, jbs_r_u32(r), err, sizeof(err));
        break;
    case JBSUP_MSG_MKDIR: {
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        uint32_t mode = jbs_r_u32(r), flags = jbs_r_u32(r), uid = jbs_r_u32(r), gid = jbs_r_u32(r);
        rc = fo_mkdir(p1, mode, flags, (uid_t)uid, (gid_t)gid, err, sizeof(err));
        break;
    }
    case JBSUP_MSG_CHOWN: {
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        uint32_t uid = jbs_r_u32(r), gid = jbs_r_u32(r), flags = jbs_r_u32(r);
        rc = fo_chown(p1, (uid_t)uid, (gid_t)gid, flags, err, sizeof(err));
        break;
    }
    case JBSUP_MSG_CHMOD:
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        rc = fo_chmod(p1, jbs_r_u32(r), jbs_r_u32(r), err, sizeof(err));
        break;
    case JBSUP_MSG_SYMLINK:
        if (!jbs_r_str(r, p2, sizeof(p2)) || !jbs_r_str(r, p1, sizeof(p1))) break;
        rc = fo_symlink(p2, p1, err, sizeof(err));
        break;
    case JBSUP_MSG_LIST_DIR:
        if (!jbs_r_str(r, p1, sizeof(p1))) break;
        rc = fo_list_dir(p1, &out, err, sizeof(err));
        break;
    case JBSUP_MSG_RENAME:
        if (!jbs_r_str(r, p1, sizeof(p1)) || !jbs_r_str(r, p2, sizeof(p2))) break;
        rc = fo_rename(p1, p2, err, sizeof(err));
        break;
    default:
        break;
    }
    if (rc == JBSUP_E_IO && errnop) {
        /* errno travels in the error text */
    }
    if (rc) {
        jbs_buf_free(&out);
        reply_error(c, type, rc, err[0] ? err : "request failed", seq);
    } else {
        send_reply(c, type, JBSUP_OK, &out, seq);
        jbs_buf_free(&out);
    }
}

static void dispatch(conn_t *c, uint16_t type, const uint8_t *payload, uint32_t plen, uint32_t seq)
{
    jbs_reader r = {.p = payload, .len = plen, .off = 0, .err = 0};
    if (type != JBSUP_MSG_AUTH && !c->authed) {
        reply_error(c, type, JBSUP_E_AUTH, "AUTH first", seq);
        close_conn(c);
        return;
    }
    switch (type) {
    case JBSUP_MSG_AUTH: do_auth(c, &r, seq); break;
    case JBSUP_MSG_HELLO: {
        jbs_buf b;
        jbs_buf_init(&b, 256);
        hello_payload(&b);
        send_reply(c, JBSUP_MSG_HELLO, JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        break;
    }
    case JBSUP_MSG_ABOUT: do_about(c, seq); break;
    case JBSUP_MSG_STAGE_BOOTSTRAP: do_stage(c, &r, seq); break;
    case JBSUP_MSG_VERIFY_BOOTSTRAP: {
        ensure_rootfd();
        if (g.rootfd < 0) return (void)reply_error(c, type, JBSUP_E_NOT_STAGED, "root missing", seq);
        if (!g.list_path[0]) return (void)reply_error(c, type, JBSUP_E_NOT_STAGED, "no bootstrap was staged", seq);
        stage_result res;
        char err[512];
        int rc = stage_verify(g.rootfd, g.list_path, &res, err, sizeof(err));
        g.verified = rc == 0;
        jbs_buf b;
        jbs_buf_init(&b, 512);
        jbs_buf_u32(&b, res.verified);
        jbs_buf_u32(&b, res.mismatches);
        jbs_buf_str(&b, res.first_mismatch);
        jbs_buf_str(&b, err);
        send_reply(c, type, rc == 0 ? JBSUP_OK : rc, &b, seq);
        jbs_buf_free(&b);
        break;
    }
    case JBSUP_MSG_BOOTSTRAP_STATUS: {
        char identity[256] = "";
        ensure_rootfd();
        int present = 0;
        if (g.rootfd >= 0) stage_marker(g.rootfd, -1, &present);
        if (g.rootfd >= 0) stage_identity(g.rootfd, identity, sizeof(identity));
        g.marked = present;
        jbs_buf b;
        jbs_buf_init(&b, 512);
        jbs_buf_u32(&b, caps_now());
        jbs_buf_u8(&b, (uint8_t)(present ? 1 : 0));
        jbs_buf_str(&b, g.cfg->root);
        jbs_buf_str(&b, identity);
        send_reply(c, type, JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        break;
    }
    case JBSUP_MSG_SET_MARKER: {
        uint8_t set = jbs_r_u8(&r);
        ensure_rootfd();
        if (g.rootfd < 0) return (void)reply_error(c, type, JBSUP_E_NOT_STAGED, "root missing", seq);
        int present = 0;
        int rc = stage_marker(g.rootfd, set, &present);
        g.marked = present;
        if (rc) reply_error(c, type, rc, "marker", seq);
        else send_reply(c, type, JBSUP_OK, NULL, seq);
        break;
    }
    case JBSUP_MSG_EXEC: do_exec(c, &r, seq); break;
    case JBSUP_MSG_EXEC_RELEASE:
    case JBSUP_MSG_EXEC_RELEASE_WAIT: do_exec_release(c, &r, type, seq); break;
    case JBSUP_MSG_WAIT: do_wait(c, &r, seq); break;
    case JBSUP_MSG_FILE_WRITE:
    case JBSUP_MSG_FILE_READ:
    case JBSUP_MSG_FILE_STAT:
    case JBSUP_MSG_FILE_DELETE:
    case JBSUP_MSG_MKDIR:
    case JBSUP_MSG_CHOWN:
    case JBSUP_MSG_CHMOD:
    case JBSUP_MSG_SYMLINK:
    case JBSUP_MSG_LIST_DIR:
    case JBSUP_MSG_RENAME: do_fileop(c, type, &r, seq); break;
    case JBSUP_MSG_PKG_INSTALL:
    case JBSUP_MSG_PKG_REMOVE:
    case JBSUP_MSG_PKG_CONFIGURE_ALL:
    case JBSUP_MSG_PKG_QUERY:
        reply_error(c, type, JBSUP_E_NOT_SUPPORTED,
                    "dpkg/apt need depth-2 exec (maintainer scripts, apt methods): blocked until a true SPTM bypass", seq);
        break;
    case JBSUP_MSG_LOG_TAIL: {
        uint32_t lines = jbs_r_u32(&r);
        jbs_buf b;
        jbs_buf_init(&b, 4096);
        log_tail(&b, lines ? lines : 100);
        send_reply(c, type, JBSUP_OK, &b, seq);
        jbs_buf_free(&b);
        break;
    }
    case JBSUP_MSG_SHUTDOWN:
        reply_error(c, type, JBSUP_OK, "bye", seq);
        log_line("shutdown requested");
        g.running = 0;
        break;
    default:
        reply_error(c, type, JBSUP_E_INVAL, "unknown message type", seq);
        break;
    }
}

/* ------------------------------------------------------------- loop */

static int read_message(conn_t *c, uint8_t **payload, uint32_t *plen, uint16_t *type, uint32_t *seq)
{
    uint8_t hdr[JBSUP_HEADER_SIZE];
    int rc = read_full(c->fd, hdr, sizeof(hdr), c->authed ? JBSUP_READ_TIMEOUT_MS : AUTH_WINDOW_MS);
    if (rc) return -1;
    uint32_t flags, plen32;
    int32_t status;
    if (jbs_hdr_decode(hdr, type, &plen32, &flags, seq, &status)) return -1;
    if (plen32 > JBSUP_PAYLOAD_MAX) return -1;
    uint8_t *p = malloc(plen32 ? plen32 : 1);
    if (!p) return -1;
    if (plen32 && read_full(c->fd, p, plen32, JBSUP_READ_TIMEOUT_MS)) {
        free(p);
        return -1;
    }
    *payload = p;
    *plen = plen32;
    return 0;
}

static void add_conn(int fd)
{
    for (int i = 0; i < MAX_CONN; i++) {
        conn_t *c = &g.conns[i];
        if (c->fd >= 0) continue;
        memset(c, 0, sizeof(*c));
        c->fd = fd;
        c->pending_job = -1;
        set_cloexec(fd);
        uid_t uid = (uid_t)-1;
        if (peer_uid(fd, &uid)) uid = (uid_t)-1;
        c->uid = uid;
        c->pid = peer_pid(fd);
        return;
    }
    close(fd);
}

static void try_callback(void)
{
    if (!g.callback_path[0]) return;
    struct stat st;
    if (stat(g.callback_path, &st) || !S_ISREG(st.st_mode)) return;
    if (st.st_mtime == g.callback_mtime && st.st_size == g.callback_seen) return;
    g.callback_mtime = st.st_mtime;
    g.callback_seen = st.st_size;
    char path[JBSUP_PATH_MAX];
    int fd = open(g.callback_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, path, sizeof(path) - 1);
    close(fd);
    if (n <= 0) return;
    path[n] = '\0';
    for (char *q = path; *q; q++) {
        if (*q == '\n' || *q == '\r' || *q == ' ') *q = '\0';
    }
    if (path[0] != '/') return;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
#ifdef __APPLE__
    un.sun_len = sizeof(un); /* Darwin sockaddr_un carries its length */
#endif
    un.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(un.sun_path)) {
        close(s);
        return;
    }
    s_strlcpy(un.sun_path, path, sizeof(un.sun_path));
    if (connect(s, (struct sockaddr *)&un, sizeof(un)) != 0) {
        if (g.callback_failures++ < 3) log_line("callback: cannot connect to %s: %s (retrying)", path, strerror(errno));
        close(s);
        /* the app may still be binding: try again on the next pass */
        g.callback_mtime = 0;
        g.callback_seen = 0;
        return;
    }
    g.callback_failures = 0;
    log_line("callback: connected to the app at %s", path);
    add_conn(s);
}

int jbsup_server(const jbsup_config *cfg, const uint8_t *token, size_t token_len)
{
    memset(&g, 0, sizeof(g));
    g.cfg = cfg;
    g.lfd = g.lfd_jb = -1;
    g.rootfd = -1;
    g.started = now_ms();
    for (int i = 0; i < MAX_CONN; i++) g.conns[i].fd = -1;
    if (token && token_len == JBSUP_TOKEN_BYTES) {
        memcpy(g.token, token, JBSUP_TOKEN_BYTES);
        g.have_token = 1;
    }
    if (cfg->callback_path && cfg->callback_path[0]) s_strlcpy(g.callback_path, cfg->callback_path, sizeof(g.callback_path));
    if (watch_init()) log_line("watcher: not available (orphans cannot be observed)");
    g.lfd = make_listener(cfg->socket_path);
    if (g.lfd < 0) {
        log_line("cannot listen on %s", cfg->socket_path);
        return 4;
    }
    try_jb_listener();
    g.running = 1;
    log_line("duosupervisor %u ready (uid=%d ppid=%d)", JBSUP_VERSION, (int)getuid(), (int)getppid());
    while (g.running) {
        struct pollfd pfds[MAX_CONN + 2];
        conn_t *owners[MAX_CONN + 2];
        int n = 0;
        pfds[n].fd = g.lfd;
        pfds[n].events = POLLIN;
        owners[n++] = NULL;
        if (g.lfd_jb >= 0) {
            pfds[n].fd = g.lfd_jb;
            pfds[n].events = POLLIN;
            owners[n++] = NULL;
        }
        for (int i = 0; i < MAX_CONN; i++) {
            if (g.conns[i].fd < 0) continue;
            pfds[n].fd = g.conns[i].fd;
            pfds[n].events = POLLIN;
            owners[n++] = &g.conns[i];
        }
        int pr = poll(pfds, (nfds_t)n, 500);
        if (pr < 0 && errno != EINTR) break;
        jobs_sweep();
        try_jb_listener();
        try_callback();
        if (pr <= 0) continue;
        for (int i = 0; i < n; i++) {
            if (!pfds[i].revents) continue;
            if (!owners[i]) {
                int fd = accept(pfds[i].fd, NULL, NULL);
                if (fd >= 0) add_conn(fd);
                continue;
            }
            conn_t *c = owners[i];
            uint8_t *payload;
            uint32_t plen, seq;
            uint16_t type;
            if (read_message(c, &payload, &plen, &type, &seq)) {
                close_conn(c);
                continue;
            }
            dispatch(c, type, payload, plen, seq);
            free(payload);
            if (c->fd < 0) continue;
        }
    }
    for (int i = 0; i < MAX_CONN; i++) close_conn(&g.conns[i]);
    if (g.lfd >= 0) close(g.lfd);
    if (g.lfd_jb >= 0) close(g.lfd_jb);
    unlink(cfg->socket_path);
    if (cfg->socket_jb_path) unlink(cfg->socket_jb_path);
    if (cfg->pid_file) unlink(cfg->pid_file);
    if (g.rootfd >= 0) close(g.rootfd);
    log_line("duosupervisor exited");
    return 0;
}
