/*
 * test_supervisor.c — host tests for duosupervisor (Linux or macOS). They
 * exercise the mechanics that do not need the Duo: the wire protocol, the
 * tar reader and staging, the two-phase shim exec, the file-op policy and the
 * socket server end to end. What they cannot show is the kernel side
 * (p_ppid rewrite, AMFI, the Sandbox exec hook).
 */
#include "exec.h"
#include "fileops.h"
#include "protocol.h"
#include "sha256.h"
#include "shim.h"
#include "stage.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_fail = 0;
#define CHECK(cond, ...)                                          \
    do {                                                          \
        if (!(cond)) {                                            \
            g_fail++;                                             \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);           \
            printf(__VA_ARGS__);                                  \
            printf("\n");                                         \
        }                                                         \
    } while (0)

static char g_tmp[1024];
static char g_fix[1024];

/* ------------------------------------------------------------ protocol */
static void test_protocol(void)
{
    jbs_buf b;
    jbs_buf_init(&b, 16);
    jbs_buf_u8(&b, 7);
    jbs_buf_u16(&b, 0xBEEF);
    jbs_buf_u32(&b, 0xDEADBEEF);
    jbs_buf_s32(&b, -5);
    jbs_buf_u64(&b, 0x0102030405060708ULL);
    jbs_buf_str(&b, "héllo");
    jbs_buf_str(&b, "");
    uint8_t raw[32];
    for (int i = 0; i < 32; i++) raw[i] = (uint8_t)i;
    jbs_buf_raw32(&b, raw);
    jbs_buf_blob(&b, "abc", 3);
    jbs_reader r = {.p = b.data, .len = b.len};
    CHECK(jbs_r_u8(&r) == 7, "u8");
    CHECK(jbs_r_u16(&r) == 0xBEEF, "u16");
    CHECK(jbs_r_u32(&r) == 0xDEADBEEF, "u32");
    CHECK(jbs_r_s32(&r) == -5, "s32");
    CHECK(jbs_r_u64(&r) == 0x0102030405060708ULL, "u64");
    char s[64];
    CHECK(!strcmp(jbs_r_str(&r, s, sizeof(s)), "héllo"), "str");
    CHECK(!strcmp(jbs_r_str(&r, s, sizeof(s)), ""), "empty str");
    uint8_t out[32];
    CHECK(jbs_r_raw32(&r, out) == 0 && !memcmp(out, raw, 32), "raw32");
    const uint8_t *d;
    uint32_t n;
    CHECK(jbs_r_blob(&r, &d, &n) == 0 && n == 3 && !memcmp(d, "abc", 3), "blob");
    CHECK(r.off == r.len, "consumed %zu of %zu", r.off, r.len);
    uint8_t hdr[JBSUP_HEADER_SIZE];
    jbs_hdr_encode(hdr, JBSUP_MSG_HELLO, 5, 0, 42, JBSUP_OK);
    uint16_t type;
    uint32_t len, flags, seq;
    int32_t status;
    CHECK(jbs_hdr_decode(hdr, &type, &len, &flags, &seq, &status) == 0 && type == JBSUP_MSG_HELLO && len == 5 && seq == 42,
          "hdr");
    hdr[0] = 0;
    CHECK(jbs_hdr_decode(hdr, &type, &len, &flags, &seq, &status) != 0, "bad magic");
    char hex[65];
    jbs_hex(raw, 32, hex);
    uint8_t back[32];
    CHECK(jbs_unhex(hex, back) == 0 && !memcmp(back, raw, 32), "hex");
    jbs_buf_free(&b);
}

/* --------------------------------------------------------------- stage */
static void test_stage(void)
{
    char root[1200], list[1200], good[1200], bad[1200], goodsha[1200], err[512];
    snprintf(root, sizeof(root), "%s/jb", g_tmp);
    snprintf(list, sizeof(list), "%s/payload-files.sha256", g_fix);
    snprintf(good, sizeof(good), "%s/good.tar", g_fix);
    snprintf(bad, sizeof(bad), "%s/bad.tar", g_fix);
    snprintf(goodsha, sizeof(goodsha), "%s/good.sha256", g_fix);
    uint8_t *text;
    size_t len;
    CHECK(read_file_all(goodsha, &text, &len, 4096) == 0, "read sha file");
    uint8_t sha[32];
    CHECK(jbs_unhex((const char *)text, sha) == 0, "unhex archive sha");
    free(text);

    int rootfd = -1;
    CHECK(stage_open_root(root, 1, &rootfd, err, sizeof(err)) == 0 && rootfd >= 0, "open root: %s", err);
    jbs_tar_stats st;
    stage_result res;
    int rc = stage_bootstrap(rootfd, good, list, sha, 0, &st, &res, err, sizeof(err));
    CHECK(rc == 0, "stage good: rc=%d %s", rc, err);
    CHECK(st.files == 3 && st.symlinks == 1 && res.mismatches == 0 && res.verified == 3, "counts files=%u links=%u mism=%u ver=%u",
          st.files, st.symlinks, res.mismatches, res.verified);
    char path[1200];
    snprintf(path, sizeof(path), "%s/usr/bin/tool", root);
    struct stat sb;
    CHECK(stat(path, &sb) == 0 && (sb.st_mode & 07777) == 0755, "tool mode %o", sb.st_mode & 07777);
    snprintf(path, sizeof(path), "%s/bin/tool", root);
    CHECK(lstat(path, &sb) == 0 && S_ISLNK(sb.st_mode), "symlink");
    CHECK(stage_verify(rootfd, list, &res, err, sizeof(err)) == 0, "verify: %s", err);

    /* tamper -> mismatch */
    snprintf(path, sizeof(path), "%s/etc/demo.conf", root);
    int fd = open(path, O_WRONLY);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1, "tamper");
    if (fd >= 0) close(fd);
    CHECK(stage_verify(rootfd, list, &res, err, sizeof(err)) == JBSUP_E_HASH_MISMATCH && res.mismatches == 1, "tamper detected");

    /* dry run of the bad archive: refused, nothing outside the root */
    snprintf(root, sizeof(root), "%s/jb2", g_tmp);
    int r2 = -1;
    CHECK(stage_open_root(root, 1, &r2, err, sizeof(err)) == 0, "open root2");
    rc = stage_bootstrap(r2, good, list, sha, 1, &st, &res, err, sizeof(err));
    CHECK(rc == 0, "dryrun good rc=%d %s", rc, err);
    rc = stage_bootstrap(r2, bad, list, NULL, 0, &st, &res, err, sizeof(err));
    CHECK(rc != 0, "bad archive accepted");
    snprintf(path, sizeof(path), "%s/evil", g_tmp);
    CHECK(access(path, F_OK) != 0, "traversal escaped");
    close(r2);
    int marker = 0;
    CHECK(stage_marker(rootfd, 1, &marker) == 0, "marker set");
    close(rootfd);
}

/* ---------------------------------------------------------------- shim */
static void test_shim(void)
{
    char *argv[] = {"/bin/echo", "shim-ok", NULL};
    char *envp[] = {"PATH=/usr/bin:/bin", NULL};
    shim_job job;
    int errnop = 0, ws, to, ee, ed;
    char err[256];
    exec_capture cap;
    CHECK(shim_begin(argv, envp, NULL, 1, &job, &errnop, err, sizeof(err)) == 0, "begin: %s", err);
    CHECK(job.pid > 0, "pid");
    /* parked: not exited yet */
    int st = 0;
    CHECK(waitpid(job.pid, &st, WNOHANG) == 0, "child should be parked");
    CHECK(kill(job.pid, 0) == 0, "child alive");
    CHECK(shim_release(&job, 0, 5000, &ws, &to, &ee, &ed, &cap) == 0, "release");
    CHECK(!to && ed && ee == 0 && WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "echo status ws=%d to=%d ed=%d ee=%d", ws, to, ed, ee);
    CHECK(cap.len == 8 && !memcmp(cap.data, "shim-ok\n", 8), "output '%.*s'", (int)cap.len, cap.data);
    exec_capture_free(&cap);

    /* exec failure: errno comes back, status 127 */
    char *bad[] = {"/nonexistent/binary", NULL};
    CHECK(shim_begin(bad, envp, NULL, 0, &job, &errnop, err, sizeof(err)) == 0, "begin bad");
    CHECK(shim_release(&job, 0, 5000, &ws, &to, &ee, &ed, &cap) == 0, "release bad");
    CHECK(ed && ee == ENOENT && WIFEXITED(ws) && WEXITSTATUS(ws) == 127, "exec failure ee=%d ws=%d", ee, ws);
    exec_capture_free(&cap);

    /* cancel: the child never execs */
    CHECK(shim_begin(argv, envp, NULL, 0, &job, &errnop, err, sizeof(err)) == 0, "begin cancel");
    CHECK(shim_release(&job, 1, 5000, &ws, &to, &ee, &ed, &cap) == 0, "release cancel");
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 125, "cancel status %d", ws);
    exec_capture_free(&cap);
}

/* ------------------------------------------------------------- fileops */
static void test_fileops(void)
{
    char norm[JBSUP_PATH_MAX], path[2048], err[256];
    CHECK(fo_normalize("/private/var/jb//usr/./bin/../lib", norm, sizeof(norm)) == 0 && !strcmp(norm, "/private/var/jb/usr/lib"), "norm %s", norm);
    CHECK(fo_normalize("relative", norm, sizeof(norm)) == JBSUP_E_INVAL, "relative");
    CHECK(fo_normalize("/../x", norm, sizeof(norm)) == JBSUP_E_REFUSED, "above root");
    CHECK(fo_check_path("/private/var/jb/usr/bin", norm, sizeof(norm)) == 0, "allow jb");
    CHECK(fo_check_path("/private/var/jbx", norm, sizeof(norm)) != 0, "prefix must end at a slash");
    CHECK(fo_check_path("/etc/passwd", norm, sizeof(norm)) == JBSUP_E_REFUSED, "deny etc");
    CHECK(fo_check_path("/private/var/db/x", norm, sizeof(norm)) == JBSUP_E_REFUSED, "deny var/db");
    CHECK(fo_check_path("/tmp/../etc/passwd", norm, sizeof(norm)) == JBSUP_E_REFUSED, "deny traversal");

    snprintf(path, sizeof(path), "%s/dir/a", g_tmp);
    CHECK(fo_mkdir(path, 0755, JBSUP_MKDIR_RECURSIVE, 0, 0, err, sizeof(err)) == 0, "mkdir -p: %s", err);
    snprintf(path, sizeof(path), "%s/dir/a/b.txt", g_tmp);
    uint64_t written = 0;
    int errnop = 0;
    const char *data = "hello file ops";
    CHECK(fo_write(path, 0644, 0, 0, JBSUP_FILE_CREATE | JBSUP_FILE_TRUNC, 0, (const uint8_t *)data, strlen(data), &written,
                   &errnop, err, sizeof(err)) == 0 && written == strlen(data), "write: %s", err);
    CHECK(fo_write("/etc/passwd", 0644, 0, 0, 0, 0, (const uint8_t *)"", 0, &written, &errnop, err, sizeof(err)) == JBSUP_E_REFUSED,
          "write outside policy");
    uint8_t buf[64];
    uint32_t got = 0;
    CHECK(fo_read(path, 6, 4, buf, &got, &errnop, err, sizeof(err)) == 0 && got == 4 && !memcmp(buf, "file", 4), "read");
    struct stat sb;
    CHECK(fo_stat(path, &sb, err, sizeof(err)) == 0 && sb.st_size == 14, "stat size %lld", (long long)sb.st_size);
    snprintf(path, sizeof(path), "%s/dir", g_tmp);
    jbs_buf list;
    jbs_buf_init(&list, 64);
    CHECK(fo_list_dir(path, &list, err, sizeof(err)) == 0, "list: %s", err);
    jbs_reader r = {.p = list.data, .len = list.len};
    const uint8_t *names;
    uint32_t n;
    uint32_t lc = jbs_r_u32(&r);
    CHECK(lc == 1 && jbs_r_blob(&r, &names, &n) == 0 && n == 2 && !memcmp(names, "a", 2), "listing count=%u n=%u", lc, n);
    jbs_buf_free(&list);
    char to[1200];
    snprintf(to, sizeof(to), "%s/dir2", g_tmp);
    CHECK(fo_rename(path, to, err, sizeof(err)) == 0, "rename: %s", err);
    CHECK(fo_symlink("dir2", path, err, sizeof(err)) == 0, "symlink: %s", err);
    CHECK(fo_delete(path, 0, err, sizeof(err)) == 0, "unlink symlink: %s", err);
    CHECK(fo_delete(to, JBSUP_DELETE_RECURSIVE, err, sizeof(err)) == 0, "rm -r: %s", err);
    CHECK(fo_delete("/tmp", JBSUP_DELETE_RECURSIVE, err, sizeof(err)) == JBSUP_E_REFUSED, "never remove /tmp");
}

/* -------------------------------------------------------------- server */
static int g_srv = -1;

static int connect_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    s_strlcpy(un.sun_path, path, sizeof(un.sun_path));
    if (connect(fd, (struct sockaddr *)&un, sizeof(un)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Sends one message, reads the reply header (+payload). Returns the status. */
static int32_t rpc(int fd, uint16_t type, jbs_buf *payload, jbs_buf *reply, uint16_t *rtype)
{
    uint8_t hdr[JBSUP_HEADER_SIZE];
    jbs_hdr_encode(hdr, type, payload ? (uint32_t)payload->len : 0, 0, 7, 0);
    if (write_full(fd, hdr, sizeof(hdr))) return -99;
    if (payload && payload->len && write_full(fd, payload->data, payload->len)) return -99;
    if (read_full(fd, hdr, sizeof(hdr), 15000)) return -98;
    uint32_t len, flags, seq;
    int32_t status;
    if (jbs_hdr_decode(hdr, rtype, &len, &flags, &seq, &status)) return -97;
    if (len) {
        uint8_t *p = malloc(len);
        if (!p) return -96;
        if (read_full(fd, p, len, 15000)) {
            free(p);
            return -95;
        }
        if (reply) {
            reply->data = p;
            reply->len = len;
        } else {
            free(p);
        }
    }
    return status;
}

static void test_server(const char *supervisor)
{
    char sock[1200], sockjb[1200], cb[1200], tok[1200], root[1200], log[1200], good[1200], list[1200];
    snprintf(sock, sizeof(sock), "%s/s.sock", g_tmp);
    snprintf(sockjb, sizeof(sockjb), "%s/srv/jb/run/duosupervisor.sock", g_tmp);
    snprintf(cb, sizeof(cb), "%s/callback", g_tmp);
    snprintf(tok, sizeof(tok), "%s/token", g_tmp);
    snprintf(root, sizeof(root), "%s/srv/jb", g_tmp);
    snprintf(log, sizeof(log), "%s/sup.log", g_tmp);
    snprintf(good, sizeof(good), "%s/good.tar", g_fix);
    snprintf(list, sizeof(list), "%s/payload-files.sha256", g_fix);
    uint8_t token[32];
    for (int i = 0; i < 32; i++) token[i] = (uint8_t)(0x10 + i);
    int tfd = open(tok, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(tfd >= 0 && write(tfd, token, 32) == 32, "token file");
    if (tfd >= 0) close(tfd);

    pid_t pid = fork();
    if (pid == 0) {
        char uid[16];
        snprintf(uid, sizeof(uid), "%d", (int)getuid());
        setpgid(0, 0);
        int devnull = open("/dev/null", O_WRONLY);
        dup2(devnull >= 0 ? devnull : 1, 2);
        execl(supervisor, supervisor, "--allow-nonroot", "--no-proof", "--socket", sock, "--socket-jb", sockjb, "--root", root,
              "--callback-file", cb, "--token-file", tok, "--allow-uids", uid, "--log", log, "--foreground", "--allow-orphan", NULL);
        _exit(127);
    }
    CHECK(pid > 0, "fork supervisor");
    for (int i = 0; i < 100 && access(sock, F_OK) != 0; i++) msleep(20);
    CHECK(access(sock, F_OK) == 0, "socket appeared");

    /* bad token */
    int fd = connect_unix(sock);
    if (fd >= 0) set_nonblock(fd, 1);
    CHECK(fd >= 0, "connect");
    jbs_buf b, rep;
    jbs_buf_init(&b, 64);
    uint8_t wrong[32];
    memset(wrong, 0, 32);
    jbs_buf_raw32(&b, wrong);
    jbs_buf_u32(&b, 501);
    jbs_buf_u32(&b, 1);
    uint16_t rt;
    CHECK(rpc(fd, JBSUP_MSG_AUTH, &b, NULL, &rt) == JBSUP_E_AUTH, "bad token refused");
    close(fd);
    jbs_buf_free(&b);

    /* unauthenticated request */
    fd = connect_unix(sock);
    if (fd >= 0) set_nonblock(fd, 1);
    CHECK(rpc(fd, JBSUP_MSG_HELLO, NULL, NULL, &rt) == JBSUP_E_AUTH, "hello before auth refused");
    close(fd);

    /* good token */
    fd = connect_unix(sock);
    if (fd >= 0) set_nonblock(fd, 1);
    jbs_buf_init(&b, 64);
    jbs_buf_raw32(&b, token);
    jbs_buf_u32(&b, 501);
    jbs_buf_u32(&b, 1);
    CHECK(rpc(fd, JBSUP_MSG_AUTH, &b, NULL, &rt) == JBSUP_OK, "auth ok");
    jbs_buf_free(&b);
    jbs_buf_init(&rep, 0);
    int32_t hs = rpc(fd, JBSUP_MSG_HELLO, NULL, &rep, &rt);
    CHECK(hs == JBSUP_OK && rt == JBSUP_MSG_HELLO, "hello status=%d type=%x", hs, rt);
    jbs_reader r = {.p = rep.data, .len = rep.len};
    uint32_t version = jbs_r_u32(&r);
    int32_t spid = jbs_r_s32(&r);
    (void)jbs_r_u32(&r);
    uint32_t caps = jbs_r_u32(&r);
    CHECK(version == JBSUP_VERSION && spid == pid && (caps & JBSUP_CAP_SHIM_EXEC) && !(caps & JBSUP_CAP_ROOT), "hello fields v=%u pid=%d caps=%x", version, spid, caps);
    free(rep.data);
    rep.data = NULL;
    rep.len = 0;
    CHECK(rpc(fd, JBSUP_MSG_ABOUT, NULL, &rep, &rt) == JBSUP_OK && rt == JBSUP_MSG_ABOUT && rep.len > 10, "about");
    CHECK(memmem(rep.data, rep.len, "blessing=unavailable", 20) != NULL, "about mentions no blessing");
    CHECK(memmem(rep.data, rep.len, "dpkg_apt=blocked", 16) != NULL, "about mentions dpkg blocked");
    free(rep.data);

    /* file ops through the socket */
    char path[1200];
    snprintf(path, sizeof(path), "%s/hello.txt", g_tmp);
    jbs_buf_init(&b, 64);
    jbs_buf_str(&b, path);
    jbs_buf_u32(&b, 0644);
    jbs_buf_u32(&b, 0);
    jbs_buf_u32(&b, 0);
    jbs_buf_u32(&b, JBSUP_FILE_CREATE | JBSUP_FILE_TRUNC);
    jbs_buf_u64(&b, 0);
    jbs_buf_blob(&b, "via socket", 10);
    CHECK(rpc(fd, JBSUP_MSG_FILE_WRITE, &b, NULL, &rt) == JBSUP_OK, "write via socket");
    jbs_buf_free(&b);
    jbs_buf_init(&b, 64);
    jbs_buf_str(&b, path);
    jbs_buf_u64(&b, 4);
    jbs_buf_u32(&b, 6);
    rep.data = NULL;
    CHECK(rpc(fd, JBSUP_MSG_FILE_READ, &b, &rep, &rt) == JBSUP_OK, "read via socket");
    r.p = rep.data;
    r.len = rep.len;
    r.off = 0;
    CHECK(jbs_r_u64(&r) == 4, "read offset");
    const uint8_t *d;
    uint32_t n;
    CHECK(jbs_r_blob(&r, &d, &n) == 0 && n == 6 && !memcmp(d, "socket", 6), "read data '%.*s'", (int)n, d);
    free(rep.data);
    jbs_buf_free(&b);
    jbs_buf_init(&b, 64);
    jbs_buf_str(&b, "/etc/passwd");
    jbs_buf_u32(&b, 0644);
    jbs_buf_u32(&b, 0);
    jbs_buf_u32(&b, 0);
    jbs_buf_u32(&b, 0);
    jbs_buf_u64(&b, 0);
    jbs_buf_blob(&b, "", 0);
    CHECK(rpc(fd, JBSUP_MSG_FILE_WRITE, &b, NULL, &rt) == JBSUP_E_REFUSED, "write /etc refused via socket");
    jbs_buf_free(&b);

    /* exec: two-phase shim */
    jbs_buf_init(&b, 128);
    jbs_buf_u32(&b, JBSUP_EXEC_CAPTURE);
    jbs_buf_u32(&b, 2);
    jbs_buf_str(&b, "/bin/echo");
    jbs_buf_str(&b, "two-phase");
    jbs_buf_u32(&b, 1);
    jbs_buf_str(&b, "PATH=/usr/bin:/bin");
    jbs_buf_str(&b, "");
    rep.data = NULL;
    CHECK(rpc(fd, JBSUP_MSG_EXEC, &b, &rep, &rt) == JBSUP_OK && rt == JBSUP_MSG_EXEC, "exec phase 1");
    r.p = rep.data;
    r.len = rep.len;
    r.off = 0;
    int32_t cpid = jbs_r_s32(&r);
    (void)jbs_r_u32(&r);
    uint8_t pending = jbs_r_u8(&r);
    CHECK(cpid > 0 && pending == 1, "phase 1 pid=%d pending=%d", cpid, pending);
    free(rep.data);
    jbs_buf_free(&b);
    /* a second EXEC while one is parked is refused */
    jbs_buf_init(&b, 64);
    jbs_buf_u32(&b, 0);
    jbs_buf_u32(&b, 1);
    jbs_buf_str(&b, "/bin/true");
    jbs_buf_u32(&b, 0);
    jbs_buf_str(&b, "");
    CHECK(rpc(fd, JBSUP_MSG_EXEC, &b, NULL, &rt) == JBSUP_E_BUSY, "second exec busy");
    jbs_buf_free(&b);
    /* release (this is where the app rewrites p_ppid on the device) */
    jbs_buf_init(&b, 32);
    jbs_buf_s32(&b, cpid);
    jbs_buf_u8(&b, 0);
    jbs_buf_u32(&b, 5000);
    rep.data = NULL;
    CHECK(rpc(fd, JBSUP_MSG_EXEC_RELEASE_WAIT, &b, &rep, &rt) == JBSUP_OK && rt == JBSUP_MSG_EXEC_RELEASE_WAIT, "release");
    r.p = rep.data;
    r.len = rep.len;
    r.off = 0;
    uint32_t eerrno = jbs_r_u32(&r);
    int32_t wst = jbs_r_s32(&r);
    uint8_t tout = jbs_r_u8(&r);
    CHECK(jbs_r_blob(&r, &d, &n) == 0 && n == 10 && !memcmp(d, "two-phase\n", 10), "exec output n=%u '%.*s'", n, (int)n, d);
    CHECK(eerrno == 0 && WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && !tout, "exec status errno=%u ws=%d to=%d", eerrno, wst, tout);
    free(rep.data);
    jbs_buf_free(&b);
    /* releasing again is NOT_FOUND */
    jbs_buf_init(&b, 32);
    jbs_buf_s32(&b, cpid);
    jbs_buf_u8(&b, 0);
    jbs_buf_u32(&b, 0);
    CHECK(rpc(fd, JBSUP_MSG_EXEC_RELEASE, &b, NULL, &rt) == JBSUP_E_NOT_FOUND, "double release");
    jbs_buf_free(&b);
    /* direct exec of a missing binary */
    jbs_buf_init(&b, 64);
    jbs_buf_u32(&b, JBSUP_EXEC_DIRECT);
    jbs_buf_u32(&b, 1);
    jbs_buf_str(&b, "/nonexistent/tool");
    jbs_buf_u32(&b, 0);
    jbs_buf_str(&b, "");
    CHECK(rpc(fd, JBSUP_MSG_EXEC, &b, NULL, &rt) != JBSUP_OK, "direct missing refused");
    jbs_buf_free(&b);
    /* direct exec with a working directory: the child runs there, and the
     * supervisor's own directory is put back afterwards. iOS has no spawn
     * file action for this (exec_direct moves the process instead), so the
     * behaviour is pinned here on the host. */
    char real[1024], here[1024];
    if (realpath(g_fix, real) && getcwd(here, sizeof(here))) {
        for (int i = 0; i < 2; i++) {
            const char *want = i == 0 ? real : here; /* 0: child in the fixtures dir, 1: supervisor's own dir restored */
            jbs_buf_init(&b, 256);
            jbs_buf_u32(&b, JBSUP_EXEC_DIRECT | JBSUP_EXEC_CAPTURE);
            jbs_buf_u32(&b, 1);
            jbs_buf_str(&b, "/bin/pwd");
            jbs_buf_u32(&b, 0);
            jbs_buf_str(&b, i == 0 ? g_fix : "");
            rep.data = NULL;
            CHECK(rpc(fd, JBSUP_MSG_EXEC, &b, &rep, &rt) == JBSUP_OK && rt == JBSUP_MSG_EXEC, "direct with cwd #%d", i);
            jbs_buf_free(&b);
            r.p = rep.data;
            r.len = rep.len;
            r.off = 0;
            int32_t dpid = jbs_r_s32(&r);
            (void)jbs_r_u8(&r);
            free(rep.data);
            CHECK(dpid > 1, "direct with cwd #%d spawned (pid %d)", i, dpid);
            if (i == 0) {
                /* Let /bin/pwd exit, then make the server loop iterate once: its
                 * job sweep now reaps the child before WAIT can. That is the path
                 * that used to lose the captured output (see jobs_sweep). */
                msleep(300);
                CHECK(rpc(fd, JBSUP_MSG_HELLO, NULL, NULL, &rt) == JBSUP_OK, "loop pass before WAIT");
            }
            jbs_buf_init(&b, 32);
            jbs_buf_s32(&b, dpid);
            jbs_buf_u32(&b, 10000);
            rep.data = NULL;
            CHECK(rpc(fd, JBSUP_MSG_WAIT, &b, &rep, &rt) == JBSUP_OK, "wait direct with cwd #%d", i);
            jbs_buf_free(&b);
            r.p = rep.data;
            r.len = rep.len;
            r.off = 0;
            uint32_t eerr = jbs_r_u32(&r);
            int32_t wst = jbs_r_s32(&r);
            (void)jbs_r_u8(&r);
            uint32_t n = 0;
            const uint8_t *d = NULL;
            CHECK(jbs_r_blob(&r, &d, &n) == 0 && n == strlen(want) + 1 && !memcmp(d, want, strlen(want)) && d[n - 1] == '\n',
                  "direct with cwd #%d ran in %s (errno=%u ws=%d, got '%.*s')", i, want, eerr, wst, (int)n, d ? (const char *)d : "");
            free(rep.data);
        }
        /* a working directory that does not exist is refused before anything is spawned */
        jbs_buf_init(&b, 256);
        jbs_buf_u32(&b, JBSUP_EXEC_DIRECT | JBSUP_EXEC_CAPTURE);
        jbs_buf_u32(&b, 1);
        jbs_buf_str(&b, "/bin/pwd");
        jbs_buf_u32(&b, 0);
        jbs_buf_str(&b, "/nonexistent/dir");
        CHECK(rpc(fd, JBSUP_MSG_EXEC, &b, NULL, &rt) == JBSUP_E_EXEC_FAILED, "direct with a missing cwd refused");
        jbs_buf_free(&b);
    }
    /* wait for an unknown pid */
    jbs_buf_init(&b, 32);
    jbs_buf_s32(&b, 999999);
    jbs_buf_u32(&b, 10);
    CHECK(rpc(fd, JBSUP_MSG_WAIT, &b, NULL, &rt) == JBSUP_E_NOT_FOUND, "wait unknown");
    jbs_buf_free(&b);
    /* package ops are honestly unsupported */
    CHECK(rpc(fd, JBSUP_MSG_PKG_INSTALL, NULL, NULL, &rt) == JBSUP_E_NOT_SUPPORTED, "pkg unsupported");

    /* staging through the socket, then the second listener comes up */
    uint8_t *text;
    size_t len;
    snprintf(path, sizeof(path), "%s/good.sha256", g_fix);
    read_file_all(path, &text, &len, 4096);
    uint8_t sha[32];
    jbs_unhex((const char *)text, sha);
    free(text);
    jbs_buf_init(&b, 4096);
    jbs_buf_str(&b, good);
    jbs_buf_raw32(&b, sha);
    jbs_buf_str(&b, list);
    jbs_buf_u32(&b, JBSUP_STAGE_DRYRUN);
    rep.data = NULL;
    int32_t drc = rpc(fd, JBSUP_MSG_STAGE_BOOTSTRAP, &b, &rep, &rt);
    CHECK(drc == JBSUP_OK, "stage dryrun status=%d", drc);
    if (drc != JBSUP_OK && rep.data) { jbs_reader dr = {.p = rep.data, .len = rep.len}; char e1[2048] = ""; (void)jbs_r_str(&dr, e1, sizeof(e1)); printf("  dryrun error '%s'\n", e1); }
    free(rep.data);
    b.len = 0;
    b.err = 0;
    jbs_buf_str(&b, good);
    jbs_buf_raw32(&b, sha);
    jbs_buf_str(&b, list);
    jbs_buf_u32(&b, JBSUP_STAGE_FORCE);
    rep.data = NULL;
    int32_t src = rpc(fd, JBSUP_MSG_STAGE_BOOTSTRAP, &b, &rep, &rt);
    CHECK(src == JBSUP_OK, "stage status=%d", src);
    if (src != JBSUP_OK && rep.data) { jbs_reader dr = {.p = rep.data, .len = rep.len}; char e1[2048] = ""; (void)jbs_r_str(&dr, e1, sizeof(e1)); printf("  stage error '%s'\n", e1); }
    r.p = rep.data;
    r.len = rep.len;
    r.off = 0;
    (void)jbs_r_u32(&r);
    (void)jbs_r_u32(&r);
    uint32_t files = jbs_r_u32(&r);
    (void)jbs_r_u32(&r);
    (void)jbs_r_u32(&r);
    uint32_t mism = jbs_r_u32(&r);
    CHECK(files == 3 && mism == 0, "stage reply files=%u mism=%u", files, mism);
    free(rep.data);
    jbs_buf_free(&b);
    snprintf(path, sizeof(path), "%s/usr/bin/tool", root);
    CHECK(access(path, X_OK) == 0, "tool extracted");
    for (int i = 0; i < 100 && access(sockjb, F_OK) != 0; i++) msleep(20);
    CHECK(access(sockjb, F_OK) == 0, "jb listener came up");
    rep.data = NULL;
    CHECK(rpc(fd, JBSUP_MSG_BOOTSTRAP_STATUS, NULL, &rep, &rt) == JBSUP_OK, "status");
    r.p = rep.data;
    r.len = rep.len;
    r.off = 0;
    caps = jbs_r_u32(&r);
    CHECK((caps & JBSUP_CAP_STAGED) && (caps & JBSUP_CAP_VERIFIED) && (caps & JBSUP_CAP_SOCK_JB), "caps after stage %x", caps);
    free(rep.data);
    rep.data = NULL;
    CHECK(rpc(fd, JBSUP_MSG_LOG_TAIL, NULL, &rep, &rt) == JBSUP_OK && rep.len > 0, "log tail");
    free(rep.data);

    /* the callback file makes the supervisor connect to a listener of ours */
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    char mine[1200];
    snprintf(mine, sizeof(mine), "%s/mine.sock", g_tmp);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    s_strlcpy(un.sun_path, mine, sizeof(un.sun_path));
    CHECK(bind(lfd, (struct sockaddr *)&un, sizeof(un)) == 0 && listen(lfd, 1) == 0, "test listener");
    set_nonblock(lfd, 1);
    int cfd = open(cb, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(cfd >= 0 && write(cfd, mine, strlen(mine)) == (ssize_t)strlen(mine), "callback file");
    if (cfd >= 0) close(cfd);
    int afd = -1;
    for (int i = 0; i < 100 && afd < 0; i++) {
        afd = accept(lfd, NULL, NULL);
        if (afd < 0 && errno == EAGAIN) {
            msleep(20);
            continue;
        }
        if (afd < 0 && errno != EINTR) break;
    }
    CHECK(afd >= 0, "supervisor called back (errno %d %s)", errno, strerror(errno));
    if (afd >= 0) {
        jbs_buf_init(&b, 64);
        jbs_buf_raw32(&b, token);
        jbs_buf_u32(&b, 501);
        jbs_buf_u32(&b, 1);
        set_nonblock(afd, 1);
        CHECK(rpc(afd, JBSUP_MSG_AUTH, &b, NULL, &rt) == JBSUP_OK, "auth on callback connection");
        jbs_buf_free(&b);
        close(afd);
    }
    close(lfd);

    CHECK(rpc(fd, JBSUP_MSG_SHUTDOWN, NULL, NULL, &rt) == JBSUP_OK, "shutdown");
    close(fd);
    int status = 0;
    for (int i = 0; i < 200; i++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        msleep(20);
    }
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "supervisor exit status %d", status);
    (void)g_srv;
}

int main(int argc, char **argv)
{
    const char *supervisor = argc > 1 ? argv[1] : "./.host/duosupervisor";
    const char *fix = argc > 2 ? argv[2] : "./.host/fixtures";
    setvbuf(stdout, NULL, _IONBF, 0);
    char tmpl[] = "/tmp/jbsuptest-XXXXXX";
    char *t = mkdtemp(tmpl);
    if (!t) return 2;
    s_strlcpy(g_tmp, t, sizeof(g_tmp));
    s_strlcpy(g_fix, fix, sizeof(g_fix));
    snprintf(g_fix, sizeof(g_fix), "%s", fix);
    test_protocol();
    test_stage();
    test_shim();
    test_fileops();
    test_server(supervisor);
    printf("%s (%d failures)\n", g_fail ? "FAILURES" : "all supervisor tests passed", g_fail);
    if (!g_fail) {
        char cmd[1200];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_tmp);
        if (system(cmd)) {}
    } else {
        printf("left in place: %s\n", g_tmp);
    }
    return g_fail ? 1 : 0;
}
