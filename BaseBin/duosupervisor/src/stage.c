#include "stage.h"

#include "log.h"
#include "protocol.h"
#include "sha256.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int stage_open_root(const char *root, int create, int *rootfd, char *err, size_t errsz)
{
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT && create) {
        /* missing parents get created 0755 as well (/private/var always exists on iOS) */
        for (char *p = (char *)root + 1; *p; p++) {
            if (*p != '/') continue;
            char save = *p;
            *p = '\0';
            mkdir(root, 0755);
            *p = save;
        }
        if (mkdir(root, 0755) != 0 && errno != EEXIST) {
            if (err && errsz) snprintf(err, errsz, "mkdir %s: %s", root, strerror(errno));
            return JBSUP_E_IO;
        }
        fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd < 0) {
        if (err && errsz) snprintf(err, errsz, "open %s: %s", root, strerror(errno));
        return errno == ENOENT ? JBSUP_E_NOT_FOUND : JBSUP_E_IO;
    }
    *rootfd = fd;
    return 0;
}

int stage_remove_all(int rootfd, char *err, size_t errsz)
{
    if (remove_children(rootfd)) {
        if (err && errsz) snprintf(err, errsz, "could not remove the existing tree: %s", strerror(errno));
        return JBSUP_E_IO;
    }
    log_line("removed the existing tree inside the root");
    return 0;
}

typedef struct {
    char *rel;
    uint32_t mode;
} dirmode_t;

typedef struct {
    int rootfd;
    const jbs_hashlist *list;
    size_t list_count;
    stage_result *res;
    int dryrun;
    int fd;
    uint32_t file_mode;
    dirmode_t *dirmodes;
    size_t ndirmodes, capdirmodes;
} sink_t;

static void note_mismatch(sink_t *s, const char *rel, const char *why)
{
    s->res->mismatches++;
    if (s->res->first_mismatch[0] == '\0') {
        snprintf(s->res->first_mismatch, sizeof(s->res->first_mismatch), "%s: %s", rel, why);
    }
    log_line("MISMATCH %s: %s", rel, why);
}

static int apply_owner_at(int rootfd, const char *rel, int fd, uint32_t uid, uint32_t gid, int symlink)
{
    if (uid == UINT32_MAX && gid == UINT32_MAX) return 0;
    uid_t u = uid == UINT32_MAX ? (uid_t)-1 : (uid_t)uid;
    gid_t g = gid == UINT32_MAX ? (gid_t)-1 : (gid_t)gid;
    if (fd >= 0) return fchown(fd, u, g);
    return fchownat(rootfd, rel, u, g, symlink ? AT_SYMLINK_NOFOLLOW : 0);
}

static int sink_mkdir(void *ctx, const char *rel, uint32_t mode, uint32_t uid, uint32_t gid)
{
    sink_t *s = ctx;
    if (!*rel) return 0; /* the root itself */
    if (s->dryrun) return 0;
    /* created permissively; the final mode is applied once the whole tree exists */
    if (mkdirat(s->rootfd, rel, (mode_t)(mode | 0700)) != 0 && errno != EEXIST) {
        log_line("mkdir %s: %s", rel, strerror(errno));
        return JBSUP_E_IO;
    }
    apply_owner_at(s->rootfd, rel, -1, uid, gid, 0);
    if (s->ndirmodes == s->capdirmodes) {
        s->capdirmodes = s->capdirmodes ? s->capdirmodes * 2 : 64;
        dirmode_t *p = realloc(s->dirmodes, s->capdirmodes * sizeof(*p));
        if (!p) return JBSUP_E_IO;
        s->dirmodes = p;
    }
    s->dirmodes[s->ndirmodes].rel = strdup(rel);
    if (!s->dirmodes[s->ndirmodes].rel) return JBSUP_E_IO;
    s->dirmodes[s->ndirmodes].mode = mode;
    s->ndirmodes++;
    return 0;
}

/* mkdir -p for the parent directory of `rel` */
static void mkdir_p_parent(int rootfd, const char *rel)
{
    char dir[JBSUP_PATH_MAX];
    size_t n = strlen(rel);
    if (n >= sizeof(dir)) return;
    memcpy(dir, rel, n + 1);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return;
    *slash = '\0';
    mkdir_p_at(rootfd, dir);
}

static int sink_file_begin(void *ctx, const char *rel, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size)
{
    sink_t *s = ctx;
    (void)size;
    if (s->dryrun) return 0;
    mkdir_p_parent(s->rootfd, rel);
    int fd = openat(s->rootfd, rel, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        log_line("create %s: %s", rel, strerror(errno));
        return errno == EEXIST ? JBSUP_E_EXISTS : JBSUP_E_IO;
    }
    apply_owner_at(s->rootfd, rel, fd, uid, gid, 0);
    s->fd = fd;
    s->file_mode = mode;
    return 0;
}

static int sink_file_write(void *ctx, const uint8_t *data, size_t len)
{
    sink_t *s = ctx;
    if (s->dryrun) return 0;
    return write_full(s->fd, data, len) ? JBSUP_E_IO : 0;
}

static int sink_file_end(void *ctx, const char *rel, uint64_t size, const uint8_t sha256[32])
{
    sink_t *s = ctx;
    if (!s->dryrun) {
        fchmod(s->fd, (mode_t)(s->file_mode & 07777));
        close(s->fd);
        s->fd = -1;
    }
    const uint8_t *want = jbs_hashlist_find(s->list, rel);
    if (!want) {
        note_mismatch(s, rel, "not listed in payload-files.sha256");
    } else if (memcmp(want, sha256, 32)) {
        char got[65], w[65];
        jbs_hex(sha256, 32, got);
        jbs_hex(want, 32, w);
        char why[200];
        snprintf(why, sizeof(why), "sha256 %s != %s", got, w);
        note_mismatch(s, rel, why);
    } else {
        s->res->verified++;
    }
    (void)size;
    return 0;
}

static int sink_symlink(void *ctx, const char *rel, const char *target, uint32_t uid, uint32_t gid)
{
    sink_t *s = ctx;
    if (s->dryrun) return 0;
    mkdir_p_parent(s->rootfd, rel);
    if (symlinkat(target, s->rootfd, rel) != 0) {
        log_line("symlink %s: %s", rel, strerror(errno));
        return errno == EEXIST ? JBSUP_E_EXISTS : JBSUP_E_IO;
    }
    apply_owner_at(s->rootfd, rel, -1, uid, gid, 1);
    return 0;
}

static int load_list(const char *list_path, jbs_hashlist **list, char *err, size_t errsz)
{
    uint8_t *text = NULL;
    size_t len = 0;
    if (read_file_all(list_path, &text, &len, JBSUP_PAYLOAD_MAX)) {
        if (err && errsz) snprintf(err, errsz, "cannot read %s", list_path);
        return JBSUP_E_NOT_FOUND;
    }
    *list = jbs_hashlist_parse((const char *)text, len, STAGE_LIST_PREFIX, NULL);
    free(text);
    if (!*list) {
        if (err && errsz) snprintf(err, errsz, "malformed SHA-256 list %s", list_path);
        return JBSUP_E_INVAL;
    }
    return 0;
}

int stage_bootstrap(int rootfd, const char *tar_path, const char *list_path, const uint8_t expected_sha[32],
                    int dryrun, jbs_tar_stats *stats, stage_result *res, char *err, size_t errsz)
{
    memset(res, 0, sizeof(*res));
    jbs_hashlist *list = NULL;
    int rc = load_list(list_path, &list, err, errsz);
    if (rc) return rc;
    sink_t s = { .rootfd = rootfd, .list = list, .list_count = jbs_hashlist_count(list), .res = res, .dryrun = dryrun, .fd = -1 };
    jbs_tar_sink sink = {
        .mkdir = sink_mkdir,
        .file_begin = sink_file_begin,
        .file_write = sink_file_write,
        .file_end = sink_file_end,
        .symlink = sink_symlink,
        .ctx = &s,
    };
    rc = jbs_tar_extract(tar_path, "var/jb", expected_sha, &sink, stats, err, errsz);
    if (rc == 0 && stats->files != s.list_count) {
        char why[160];
        snprintf(why, sizeof(why), "archive has %u files, list has %zu", stats->files, s.list_count);
        note_mismatch(&s, "(count)", why);
    }
    if (rc == 0 && res->mismatches && !err[0]) snprintf(err, errsz, "%u file(s) failed verification, first: %s", res->mismatches, res->first_mismatch);
    if (rc == 0 && res->mismatches) rc = JBSUP_E_HASH_MISMATCH;
    if (rc == 0 && !dryrun) {
        /* final directory modes, last created first (children before parents) */
        for (size_t i = s.ndirmodes; i > 0; i--) {
            fchmodat(rootfd, s.dirmodes[i - 1].rel, (mode_t)(s.dirmodes[i - 1].mode & 07777), 0);
        }
    }
    for (size_t i = 0; i < s.ndirmodes; i++) free(s.dirmodes[i].rel);
    free(s.dirmodes);
    jbs_hashlist_free(list);
    return rc;
}

int stage_verify(int rootfd, const char *list_path, stage_result *res, char *err, size_t errsz)
{
    memset(res, 0, sizeof(*res));
    jbs_hashlist *list = NULL;
    int rc = load_list(list_path, &list, err, errsz);
    if (rc) return rc;
    size_t count = jbs_hashlist_count(list);
    for (size_t i = 0; i < count; i++) {
        const char *rel = jbs_hashlist_rel(list, i);
        const uint8_t *want = jbs_hashlist_at(list, i);
        int fd = openat(rootfd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            res->mismatches++;
            if (!res->first_mismatch[0]) snprintf(res->first_mismatch, sizeof(res->first_mismatch), "%s: %s", rel, strerror(errno));
            continue;
        }
        uint8_t got[32];
        uint64_t bytes = 0;
        int bad = jbs_sha256_fd(fd, UINT64_MAX, got, &bytes);
        close(fd);
        if (bad || memcmp(got, want, 32)) {
            res->mismatches++;
            if (!res->first_mismatch[0]) snprintf(res->first_mismatch, sizeof(res->first_mismatch), "%s: sha256 mismatch", rel);
        } else {
            res->verified++;
        }
    }
    jbs_hashlist_free(list);
    if (res->mismatches) {
        if (err && errsz) snprintf(err, errsz, "%u file(s) failed verification, first: %s", res->mismatches, res->first_mismatch);
        return JBSUP_E_HASH_MISMATCH;
    }
    return 0;
}

int stage_marker(int rootfd, int set, int *present)
{
    struct stat st;
    int exists = fstatat(rootfd, JBSUP_MARKER_RELATIVE_PATH, &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (present) *present = exists;
    /* set > 0: create, set == 0: remove, set < 0: query only. The marker is
     * never created implicitly: Sileo and the package tools take it as
     * "strapped", which the depth-1 flow is not. */
    if (set > 0 && !exists) {
        int fd = openat(rootfd, JBSUP_MARKER_RELATIVE_PATH, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd < 0) return JBSUP_E_IO;
        const char text[] = "strapped by duosupervisor (Dopamine Duo SPTM-free flow)\n";
        write_full(fd, text, sizeof(text) - 1);
        close(fd);
        log_line("marker %s created", JBSUP_MARKER_RELATIVE_PATH);
    } else if (set == 0 && exists) {
        if (unlinkat(rootfd, JBSUP_MARKER_RELATIVE_PATH, 0) != 0) return JBSUP_E_IO;
        log_line("marker %s removed", JBSUP_MARKER_RELATIVE_PATH);
    }
    return 0;
}

int stage_identity(int rootfd, char *line, size_t linesz)
{
    int fd = openat(rootfd, JBSUP_IDENTITY_RELATIVE_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return JBSUP_E_NOT_FOUND;
    char buf[256];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return JBSUP_E_NOT_FOUND;
    buf[n] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    s_strlcpy(line, buf, linesz);
    return 0;
}
