/*
 * main.c — duosupervisor, the root supervisor of the SPTM-free Duo jailbreak
 * flow (notes/swarm/B10-jailbreak-flow.md).
 *
 * launchd starts it (RemoteCall -> posix_spawn inside pid 1, persona root),
 * so it is uid 0, unsandboxed and a child of pid 1. That last fact is what
 * lets an untrusted image run at all on 24B91034 (B9 §1). It serves a token
 * authenticated AF_UNIX socket: staging of the re-signed bootstrap tarball,
 * depth-1 exec through the two-phase p_ppid shim, file operations under an
 * allow-list, and an honest "about" status.
 *
 * Signing: ad-hoc, NO entitlements. The Procursus entitlement set
 * (platform-application, ~200 com.apple.private.*) makes AMFI reject the
 * binary on the Duo (B9 §6.1). Optional development signing with one Apple
 * Development identity is documented in README.md.
 */
#include "ipc.h"
#include "log.h"
#include "supervisor.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* launchd-issued sandbox extensions: consumed here, not in the app, so the
 * supervisor itself can leave its container (the sidestep helper needs this). */
extern int64_t sandbox_extension_consume(const char *token);

static const char *const kDefaultRoot = "/private/var/jb";
static const char *const kDefaultSocket = JBSUP_SOCKET_TMP;
static const char *const kDefaultSocketJB = JBSUP_SOCKET_JB;
static const char *const kDefaultCallback = JBSUP_CALLBACK_PATH;
static const char *const kDefaultProof = JBSUP_PROOF_PATH;

static const char *g_socket = NULL;
static const char *g_socket_jb = NULL;

static void on_signal(int sig)
{
    (void)sig;
    if (g_socket) unlink(g_socket);
    if (g_socket_jb) unlink(g_socket_jb);
    _exit(0);
}

static int write_text(const char *path, const char *text, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t n = strlen(text);
    int rc = write_full(fd, text, n) ? -1 : 0;
    fchmod(fd, mode);
    close(fd);
    return rc;
}

static void proof_text(char *out, size_t outsz, int root)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    snprintf(out, outsz,
             "duosupervisor=%u\n"
             "pid=%d ppid=%d\n"
             "uid=%d euid=%d gid=%d %s\n"
             "launchd_child=%d\n"
             "root=%s\n"
             "socket=%s\n"
             "epoch=%lld\n"
             "note=spawned by launchd through the Duo RemoteCall session; not persistent, gone after a reboot\n",
             JBSUP_VERSION, (int)getpid(), (int)getppid(), (int)getuid(), (int)geteuid(), (int)getgid(),
             root ? "root=YES" : "root=NO", getppid() == 1 ? 1 : 0, kDefaultRoot, kDefaultSocket,
             (long long)ts.tv_sec);
}

/* Writes the proof file (0666 so that the app can read it). 0 or -1. */
static int write_proof(const char *path, int root)
{
    char text[1024];
    proof_text(text, sizeof(text), root);
    int rc = write_text(path, text, 0666);
    if (rc) {
        /* the parent directory may be missing on a host test */
        char dir[JBSUP_PATH_MAX];
        s_strlcpy(dir, path, sizeof(dir));
        char *slash = strrchr(dir, '/');
        if (slash && slash != dir) {
            *slash = '\0';
            mkdir(dir, 0755);
            rc = write_text(path, text, 0666);
        }
    }
    log_line("proof %s: %s", path, rc ? strerror(errno) : "written");
    return rc;
}

static void usage(FILE *f)
{
    fprintf(f,
            "duosupervisor %u - root supervisor for the SPTM-free Duo flow\n"
            "usage: duosupervisor [--root DIR] [--socket PATH] [--socket-jb PATH] [--callback-file PATH]\n"
            "                           [--token-file PATH | --no-token] [--pid-file PATH] [--log PATH]\n"
            "                           [--allow-uids 0,501] [--allow-orphan] [--allow-nonroot] [--no-proof]\n"
            "                           [--proof PATH] [--foreground]\n"
            "                   --version | --about | --help\n"
            "defaults: root=%s socket=%s socket-jb=%s callback=%s proof=%s\n",
            JBSUP_VERSION, kDefaultRoot, kDefaultSocket, kDefaultSocketJB, kDefaultCallback, kDefaultProof);
}

int main(int argc, char **argv)
{
    /* The very first thing: open the raw early log, so every later failure is
     * visible even when the main log cannot be opened (sandbox denial). */
    for (int i = 1; i + 1 < argc; ++i) {
        if (!strcmp(argv[i], "--early-log")) {
            int fd = open(argv[i + 1], O_WRONLY | O_CREAT | O_APPEND, 0666);
            log_set_early_fd(fd);
            if (fd >= 0) {
                char line[256];
                int n = snprintf(line, sizeof(line), "early log: pid=%d ppid=%d uid=%d euid=%d\n",
                                 getpid(), getppid(), getuid(), geteuid());
                ssize_t ignored = write(fd, line, (size_t)(n > 0 ? n : 0));
                (void)ignored;
            }
            break;
        }
    }

    jbsup_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.root = kDefaultRoot;
    cfg.socket_path = kDefaultSocket;
    cfg.socket_jb_path = kDefaultSocketJB;
    cfg.callback_path = kDefaultCallback;
    const char *token_file = NULL;
    const char *extensions_file = NULL;
    int app_selfcheck = 0;
    const char *proof_path = kDefaultProof;
    int no_token = 0, no_proof = 0, allow_nonroot = 0, foreground = 0;
    uint8_t token[JBSUP_TOKEN_BYTES];

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--version") || !strcmp(a, "-v")) {
            printf("duosupervisor %u\n", JBSUP_VERSION);
            return 0;
        } else if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage(stdout);
            return 0;
        } else if (!strcmp(a, "--about")) {
            char text[1024];
            proof_text(text, sizeof(text), getuid() == 0 && geteuid() == 0);
            fputs(text, stdout);
            printf("exec_routes=shim(two-phase p_ppid, depth 1) direct(diagnostic, expect EPERM) orphan(optional, untested on the Duo)\n"
                   "blessing=unavailable (needs _zalloc_ro_mut; RemoteCall is EL0-only)\n"
                   "dpkg_apt=blocked until a true SPTM bypass\n");
            return 0;
        } else if (!strcmp(a, "--root") && i + 1 < argc) cfg.root = argv[++i];
        else if (!strcmp(a, "--socket") && i + 1 < argc) cfg.socket_path = argv[++i];
        else if (!strcmp(a, "--socket-jb") && i + 1 < argc) cfg.socket_jb_path = argv[++i];
        else if (!strcmp(a, "--callback-file") && i + 1 < argc) cfg.callback_path = argv[++i];
        else if (!strcmp(a, "--token-file") && i + 1 < argc) token_file = argv[++i];
        else if (!strcmp(a, "--extensions-file") && i + 1 < argc) extensions_file = argv[++i];
        else if (!strcmp(a, "--app-selfcheck")) app_selfcheck = 1;
        else if (!strcmp(a, "--early-log") && i + 1 < argc) { i++; }   /* consumed before parsing, below */
        else if (!strcmp(a, "--pid-file") && i + 1 < argc) cfg.pid_file = argv[++i];
        else if (!strcmp(a, "--log") && i + 1 < argc) cfg.log_path = argv[++i];
        else if (!strcmp(a, "--allow-uids") && i + 1 < argc) cfg.allow_uids = argv[++i];
        else if (!strcmp(a, "--proof") && i + 1 < argc) proof_path = argv[++i];
        else if (!strcmp(a, "--no-token")) no_token = 1;
        else if (!strcmp(a, "--no-proof")) no_proof = 1;
        else if (!strcmp(a, "--allow-orphan")) cfg.allow_orphan = 1;
        else if (!strcmp(a, "--allow-nonroot")) allow_nonroot = 1;
        else if (!strcmp(a, "--foreground")) foreground = 1, cfg.foreground_log = 1;
        else if (!strcmp(a, "--strict-root")) cfg.strict_root = 1;
        else {
            fprintf(stderr, "duosupervisor: unknown argument %s\n", a);
            usage(stderr);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);
    g_socket = cfg.socket_path;
    g_socket_jb = cfg.socket_jb_path;

    int root = getuid() == 0 && geteuid() == 0;
    if (log_init(cfg.log_path, foreground) != 0) {
        int saved = errno;
        log_line("log_init %s FAILED errno=%d (%s) -- lines go to the early log only", cfg.log_path ? cfg.log_path : "(none)",
                 saved, strerror(saved));
    }
    log_line("duosupervisor %u starting: uid=%d euid=%d ppid=%d", JBSUP_VERSION, (int)getuid(), (int)geteuid(),
             (int)getppid());

    /* 0b. launched normally as its own app (never from launchd): this exec is
     * what validates the code signature and caches the cs_blob on the vnode, so
     * launchd's later exec needs no amfid round trip inside a session (K3). */
    if (app_selfcheck) {
        fprintf(stderr, "duosupervisor selfcheck: uid=%d euid=%d gid=%d ppid=%d\n",
                getuid(), geteuid(), getgid(), getppid());
        return 0;
    }

    /* 1. uid check: the flow depends on it; refuse to serve otherwise */
    if (!root) {
        log_line("NOT ROOT: uid=%d euid=%d (launchd persona spawn failed or started by hand)", (int)getuid(),
                 (int)geteuid());
        if (!allow_nonroot) {
            if (!no_proof) {
                char text[1024];
                proof_text(text, sizeof(text), 0);
                write_text(proof_path, text, 0666);
            }
            fprintf(stderr, "duosupervisor: not root (uid=%d); use --allow-nonroot for host tests\n", (int)getuid());
            return 3;
        }
    }

    /* 2. proof file */
    if (!no_proof && write_proof(proof_path, root)) log_line("proof: could not write %s", proof_path);

    /* 3. token */
    const uint8_t *tokenp = NULL;
    if (token_file) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (read_file_all(token_file, &data, &len, 4096)) {
            log_line("token: cannot read %s", token_file);
            fprintf(stderr, "duosupervisor: cannot read the token file\n");
            return 5;
        }
        if (len < JBSUP_TOKEN_BYTES) {
            free(data);
            log_line("token: %s is shorter than %u bytes", token_file, JBSUP_TOKEN_BYTES);
            return 5;
        }
        memcpy(token, data, JBSUP_TOKEN_BYTES);
        free(data);
        tokenp = token;
    } else if (!no_token) {
        fprintf(stderr, "duosupervisor: --token-file is required (or --no-token for a host test)\n");
        return 2;
    }

    /* 3b. sandbox extensions issued by launchd for this supervisor */
    if (extensions_file) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (read_file_all(extensions_file, &data, &len, 65536)) {
            log_line("extensions: cannot read %s", extensions_file);
        } else {
            int consumed = 0;
            char *cursor = (char *)data;
            while (cursor && *cursor) {
                char *end = strpbrk(cursor, "\r\n");
                if (end) *end = 0;
                if (strlen(cursor) > 16) {
                    int64_t handle = sandbox_extension_consume(cursor);
                    log_line("extension consume -> %lld", (long long)handle);
                    if (handle >= 0) consumed++;
                }
                if (!end) break;
                cursor = end + 1;
            }
            log_line("extensions: %d consumed from %s", consumed, extensions_file);
            free(data);
        }
    }

    /* 4. pid file */
    if (cfg.pid_file) {
        char pb[64];
        snprintf(pb, sizeof(pb), "%d\n", (int)getpid());
        write_text(cfg.pid_file, pb, 0644);
    }

    /* 5. serve */
    return jbsup_server(&cfg, tokenp, tokenp ? JBSUP_TOKEN_BYTES : 0);
}
