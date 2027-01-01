/*
 * libsileosbx.c — the Sileo-side half of the Duo sidestep.
 *
 * Loaded into Sileo (org.coolstar.SileoStore) at process start, as an
 * LC_LOAD_DYLIB that the host tool BaseBin/sileosbx/tools/sileo_prep.py adds
 * to the Sileo binary. Sileo is a normal development-signed, sandboxed app;
 * no root process is needed for this half (the Dopamine app can stage the
 * bootstrap itself, or let a rooted supervisor do it — K3). Either way the
 * Dopamine app has launchd issue
 * sandbox extension tokens (sandbox_extension_issue_file inside pid 1) and
 * leaves them in this app's own container, one per line. This constructor
 * consumes them here, repairs the one symlink Sileo depends on, writes a
 * small log, and returns. Nothing else: no hooks, no threads, no exec.
 *
 * Pure C, libSystem only. Every step is best effort and logged; a failure
 * never aborts Sileo (it then simply runs without the extra access, which is
 * what an unjailbroken Sileo does anyway).
 *
 * Paths, relative to $HOME (the app's data container):
 *   Library/Caches/duo_sileo_tokens   in:  tokens, one per line
 *   Library/Caches/libsileosbx.log    out: what happened, appended per launch
 *   Library/Sileo/Database            created: Sileo's database directory
 *
 * The symlink: with /var/jb/.procursus_strapped present Sileo prefixes its
 * cache directory with /var/jb (Sileo/AppDelegate.swift: `prefix + old.path`),
 * and tools resolve /var/jb/var/mobile/Library/Sileo through the real
 * /private/var/mobile. After a reinstall the container UUID changes and that
 * link is stale, so it is re-pointed at the CURRENT container on every
 * launch while the read-write token for "/" is in effect.
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if !defined(PATH_MAX)
#define PATH_MAX 1024
#endif

#define DSB_TOKENS_RELATIVE "Library/Caches/duo_sileo_tokens"
#define DSB_LOG_RELATIVE     "Library/Caches/libsileosbx.log"
#define DSB_SILEO_RELATIVE   "Library/Sileo"
#define DSB_SILEO_LINK       "/private/var/mobile/Library/Sileo"
#define DSB_MAX_TOKENS       16
#define DSB_TOKEN_FILE_MAX   (64 * 1024)
#define DSB_MIN_TOKEN_LENGTH 16

/* sandbox_extension_consume(const char *token) is looked up, never linked:
 * private libsystem_sandbox. launchd issued the tokens; the consumer handle
 * is an integer (the first consume in the Dopamine app answered 1 on the
 * Duo, 2027-01-01 20:44). A handle > 0 is a success and is kept for the life
 * of the process: releasing it would revoke the extension. */
typedef int64_t (*dsb_consume_fn)(const char *token);

static int64_t g_consumers[DSB_MAX_TOKENS];
static unsigned g_consumed;
static char g_log_path[PATH_MAX];
static int g_log_ready;

__attribute__((format(printf, 1, 2)))
static void dsx_log(const char *fmt, ...)
{
    if (!g_log_ready) return;
    int fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char line[2048];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    int n = snprintf(line, sizeof(line), "%04d-%02d-%02d %02d:%02d:%02d pid=%d ",
                     tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, (int)getpid());
    if (n < 0 || (size_t)n >= sizeof(line)) n = 0;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    va_end(ap);
    size_t total = strlen(line);
    if (total >= sizeof(line) - 1) total = sizeof(line) - 2;
    line[total++] = '\n';
    line[total] = '\0';
    ssize_t ignored = write(fd, line, total);
    (void)ignored;
    close(fd);
}

static char *dsx_read_file(const char *path, size_t *length)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    char *buffer = (char *)malloc(DSB_TOKEN_FILE_MAX + 1);
    if (!buffer) {
        close(fd);
        return NULL;
    }
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buffer + total, DSB_TOKEN_FILE_MAX - total);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
        if (total >= DSB_TOKEN_FILE_MAX) break;
    }
    close(fd);
    buffer[total] = '\0';
    if (length) *length = total;
    return buffer;
}

static void dsx_mkdir_p(const char *path)
{
    char copy[PATH_MAX];
    if (strlen(path) >= sizeof(copy)) return;
    strcpy(copy, path);
    for (char *p = copy + 1; *p; p++) {
        if (*p != '/') continue;
        char save = *p;
        *p = '\0';
        mkdir(copy, 0755);
        *p = save;
    }
    mkdir(copy, 0755);
}

static int dsx_is_symlink_to(const char *link, const char *expected)
{
    char target[PATH_MAX];
    ssize_t n = readlink(link, target, sizeof(target) - 1);
    if (n < 0) return -1;
    target[n] = '\0';
    return strcmp(target, expected) == 0;
}

/* Point DSB_SILEO_LINK at <home>/Library/Sileo. Only a symlink is ever
 * replaced; a real directory or file there is somebody's data and is left
 * alone (Sileo then fails its database open, which the log says plainly). */
static void dsx_repair_sileo_link(const char *home)
{
    char target[PATH_MAX];
    if (snprintf(target, sizeof(target), "%s/%s", home, DSB_SILEO_RELATIVE) >= (int)sizeof(target)) return;

    /* Inside our own container: needs no token. */
    char database[PATH_MAX];
    snprintf(database, sizeof(database), "%s/Database", target);
    dsx_mkdir_p(database);

    struct stat st;
    if (lstat(DSB_SILEO_LINK, &st) != 0) {
        if (errno != ENOENT) {
            dsx_log("link %s: lstat failed errno=%d", DSB_SILEO_LINK, errno);
            return;
        }
        if (symlink(target, DSB_SILEO_LINK) == 0) {
            dsx_log("link %s -> %s created", DSB_SILEO_LINK, target);
        } else {
            dsx_log("link %s -> %s NOT created (symlink errno=%d; needs the / token)", DSB_SILEO_LINK, target, errno);
        }
        return;
    }
    if (!S_ISLNK(st.st_mode)) {
        dsx_log("link %s is not a symlink (mode 0%o); left alone. Sileo expects it to point at %s",
                DSB_SILEO_LINK, (unsigned)(st.st_mode & 07777), target);
        return;
    }
    int same = dsx_is_symlink_to(DSB_SILEO_LINK, target);
    if (same == 1) {
        dsx_log("link %s already points at %s", DSB_SILEO_LINK, target);
        return;
    }
    if (unlink(DSB_SILEO_LINK) != 0) {
        dsx_log("link %s: stale, unlink failed errno=%d", DSB_SILEO_LINK, errno);
        return;
    }
    if (symlink(target, DSB_SILEO_LINK) == 0) {
        dsx_log("link %s -> %s repaired (the container UUID changed)", DSB_SILEO_LINK, target);
    } else {
        dsx_log("link %s -> %s NOT repaired (symlink errno=%d)", DSB_SILEO_LINK, target, errno);
    }
}

__attribute__((constructor))
static void dsx_init(void)
{
    const char *home = getenv("HOME");

    if (!home || !*home) {
        /* No container: nothing to log into either. */
        return;
    }
    if (snprintf(g_log_path, sizeof(g_log_path), "%s/%s", home, DSB_LOG_RELATIVE) >= (int)sizeof(g_log_path)) return;
    char caches[PATH_MAX];
    snprintf(caches, sizeof(caches), "%s/Library/Caches", home);
    dsx_mkdir_p(caches);
    g_log_ready = 1;

    dsx_log("---- libsileosbx: uid=%d euid=%d home=%s", (int)getuid(), (int)geteuid(), home);

    /* 1. the tokens launchd issued for Sileo, consumed in this process */
    dsb_consume_fn consume = (dsb_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!consume) {
        void *handle = dlopen("/usr/lib/libsandbox.1.dylib", RTLD_LAZY | RTLD_LOCAL);
        if (handle) consume = (dsb_consume_fn)dlsym(handle, "sandbox_extension_consume");
    }
    if (!consume) {
        dsx_log("sandbox_extension_consume is unavailable; nothing consumed");
    } else {
        char tokens_path[PATH_MAX];
        if (snprintf(tokens_path, sizeof(tokens_path), "%s/%s", home, DSB_TOKENS_RELATIVE) >= (int)sizeof(tokens_path)) {
            dsx_log("tokens path too long");
            return;
        }
        size_t length = 0;
        char *data = dsx_read_file(tokens_path, &length);
        if (!data) {
            dsx_log("tokens: %s cannot be read (errno=%d); run the Dopamine sidestep flow first", tokens_path, errno);
        } else {
            dsx_log("tokens: %zu bytes from %s", length, tokens_path);
            char *cursor = data;
            while (cursor && *cursor) {
                while (*cursor == ' ' || *cursor == '\t') cursor++;
                char *end = strpbrk(cursor, "\r\n");
                if (end) *end = '\0';
                size_t n = strlen(cursor);
                while (n && (cursor[n - 1] == ' ' || cursor[n - 1] == '\t')) cursor[--n] = '\0';
                if (n == 0 || cursor[0] == '#') {
                    /* empty line or comment */
                } else if (n < DSB_MIN_TOKEN_LENGTH) {
                    dsx_log("token: ignored a %zu-byte line", n);
                } else if (g_consumed >= DSB_MAX_TOKENS) {
                    dsx_log("token: more than %d lines; the rest are ignored", DSB_MAX_TOKENS);
                    break;
                } else {
                    int64_t handle = consume(cursor);
                    if (handle > 0) {
                        g_consumers[g_consumed++] = handle;
                        dsx_log("token: consumed handle=%lld (%zu bytes)", (long long)handle, n);
                    } else {
                        dsx_log("token: NOT consumed, sandbox_extension_consume returned %lld", (long long)handle);
                    }
                }
                if (!end) break;
                cursor = end + 1;
            }
            memset(data, 0, length);
            free(data);
        }
    }
    dsx_log("tokens: %u consumed", g_consumed);

    /* 2. the one path Sileo cannot repair by itself */
    dsx_repair_sileo_link(home);

    /* 3. that is all */
    dsx_log("---- done");
}
